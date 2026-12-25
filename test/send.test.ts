import { afterEach, beforeAll, describe, expect, it, vi } from "vite-plus/test";
import { encryptPayload } from "../src/encrypt";
import {
	InvalidSubscriptionError,
	isPushServiceEndpoint,
	rawPayload,
	sendPushNotification,
	topicFromString,
	WebPushError,
} from "../src/send";
import type { PushSubscriptionData, VapidConfig } from "../src/types";
import { generateVapidKeys, uint8ArrayToUrlBase64 } from "../src/vapid";
import {
	type ClientKeys,
	decodeJwtSegment,
	decryptAes128gcm,
	headersOf,
	makeClientKeys,
	stubFetch,
	vapidJwtFromAuthorization,
	verifyJwtSignature,
} from "./helpers";

const ENDPOINT = "https://fcm.googleapis.com/fcm/send/abc123";
const payload = { title: "Hi", body: "There", url: "https://example.com/open" };

let vapid: VapidConfig;
let client: ClientKeys;

beforeAll(async () => {
	const keys = await generateVapidKeys();
	vapid = { ...keys, subject: "mailto:admin@example.com" };
	client = await makeClientKeys();
});

const subscription = (): PushSubscriptionData => ({
	endpoint: ENDPOINT,
	keys: { p256dh: client.p256dh, auth: client.auth },
});

const stubResponse = (response: Response): void => {
	vi.stubGlobal(
		"fetch",
		vi.fn<(input: string | URL | Request, init?: RequestInit) => Promise<Response>>(
			async () => response,
		),
	);
};

/** A body that sends `text`, then nothing more until the request's signal aborts it. */
const stalledBody = (text: string, signal: AbortSignal): ReadableStream<Uint8Array> =>
	new ReadableStream({
		start: (controller) => {
			controller.enqueue(new TextEncoder().encode(text));
			signal.addEventListener("abort", () => controller.error(signal.reason));
		},
	});

const stubStalledResponse = (init: ResponseInit): void => {
	vi.stubGlobal(
		"fetch",
		vi.fn<(input: string | URL | Request, init: RequestInit) => Promise<Response>>(
			async (_input, { signal }) =>
				new Response(stalledBody("partial", signal as AbortSignal), init),
		),
	);
};

const vapidJwtOf = (mock: ReturnType<typeof stubFetch>): string =>
	vapidJwtFromAuthorization(headersOf(mock).Authorization);

const vapidClaimsOf = (mock: ReturnType<typeof stubFetch>): { aud: string; exp: number } =>
	decodeJwtSegment(vapidJwtOf(mock).split(".")[1]) as { aud: string; exp: number };

afterEach(() => {
	vi.unstubAllGlobals();
});

describe("sendPushNotification — request shape & encryption", () => {
	it("posts a correctly shaped aes128gcm request", async () => {
		const mock = stubFetch(201);
		const ok = await sendPushNotification(subscription(), payload, vapid);
		expect(ok).toBe(true);
		expect(mock).toHaveBeenCalledOnce();

		const [url, init] = mock.mock.calls[0];
		expect(url).toBe(ENDPOINT);
		expect(init?.method).toBe("POST");

		const h = headersOf(mock);
		expect(h["Content-Encoding"]).toBe("aes128gcm");
		expect(h["Content-Type"]).toBe("application/octet-stream");
		expect(h.TTL).toBe("86400");
		expect(h.Authorization).toMatch(/^vapid t=.+, k=.+$/);
		expect(h.Authorization).toContain(`k=${vapid.publicKey}`);
		expect(await verifyJwtSignature(vapidJwtOf(mock), vapid.publicKey)).toBe(true);
	});

	it("signs the VAPID aud claim as the push service origin, not the full endpoint", async () => {
		const mock = stubFetch(201);
		await sendPushNotification(subscription(), payload, vapid);
		expect(vapidClaimsOf(mock).aud).toBe("https://fcm.googleapis.com");
	});

	it("builds the RFC 8188 header (salt | rs=4096 | idlen=65 | keyid)", async () => {
		const mock = stubFetch(201);
		await sendPushNotification(subscription(), payload, vapid);

		const body = new Uint8Array((mock.mock.calls[0][1] as RequestInit).body as ArrayBuffer);
		expect(body.length).toBeGreaterThan(21 + 65);
		const rs = new DataView(body.buffer, body.byteOffset, body.byteLength).getUint32(16, false);
		expect(rs).toBe(4096);
		expect(body[20]).toBe(65);
	});

	it("round-trips the payload: the browser could decrypt it (RFC 8291)", async () => {
		const mock = stubFetch(201);
		await sendPushNotification(subscription(), payload, vapid);

		const body = new Uint8Array((mock.mock.calls[0][1] as RequestInit).body as ArrayBuffer);
		const plaintext = await decryptAes128gcm(body, client);
		expect(new TextDecoder().decode(plaintext)).toBe(JSON.stringify(payload));
	});

	it("uses a fresh salt and ephemeral key on every send", async () => {
		const m1 = stubFetch(201);
		await sendPushNotification(subscription(), payload, vapid);
		const b1 = new Uint8Array((m1.mock.calls[0][1] as RequestInit).body as ArrayBuffer);
		vi.unstubAllGlobals();
		const m2 = stubFetch(201);
		await sendPushNotification(subscription(), payload, vapid);
		const b2 = new Uint8Array((m2.mock.calls[0][1] as RequestInit).body as ArrayBuffer);
		expect(b1.slice(0, 16)).not.toEqual(b2.slice(0, 16));
		expect(b1).not.toEqual(b2);
	});
});

describe("sendPushNotification — status handling", () => {
	it.each([200, 201, 204])("returns true on %i", async (status) => {
		stubFetch(status);
		expect(await sendPushNotification(subscription(), payload, vapid)).toBe(true);
	});

	it.each([404, 410])("returns false (dead subscription) on %i", async (status) => {
		stubFetch(status);
		expect(await sendPushNotification(subscription(), payload, vapid)).toBe(false);
	});

	it("throws WebPushError with status/retryAfter on 429", async () => {
		stubFetch(429, "Too Many Requests", { "Retry-After": "120" });
		const err = await sendPushNotification(subscription(), payload, vapid).catch((e) => e);
		expect(err).toBeInstanceOf(WebPushError);
		expect(err).toMatchObject({
			statusCode: 429,
			retryAfter: "120",
			retryAfterMs: 120000,
			endpoint: ENDPOINT,
			body: "err-body",
		});
		expect(err.message).toMatch(/rate limit/i);
	});

	it("keeps only the first 4 KB of an endless error body, then cancels the stream", async () => {
		let cancelled = false;
		const endless = new ReadableStream<Uint8Array>({
			pull: (controller) => controller.enqueue(new Uint8Array(1000).fill(0x78)),
			cancel: () => {
				cancelled = true;
			},
		});
		vi.stubGlobal(
			"fetch",
			vi.fn<(input: string | URL | Request, init?: RequestInit) => Promise<Response>>(
				async () => new Response(endless, { status: 500 }),
			),
		);

		const err = await sendPushNotification(subscription(), payload, vapid).catch((e) => e);
		expect(err).toBeInstanceOf(WebPushError);
		expect(err.body).toBe("x".repeat(4096));
		expect(cancelled).toBe(true);
	});

	it("still throws the WebPushError when cancelling the rest of the body fails", async () => {
		const failingCancel = new ReadableStream<Uint8Array>({
			pull: (controller) => controller.enqueue(new Uint8Array(1000).fill(0x78)),
			cancel: () => {
				throw new Error("connection reset");
			},
		});
		stubResponse(new Response(failingCancel, { status: 500 }));

		const err = await sendPushNotification(subscription(), payload, vapid).catch((e) => e);
		expect(err).toBeInstanceOf(WebPushError);
		expect(err.statusCode).toBe(500);
	});

	it("drops a character the 4 KB cut splits, rather than ending the body on U+FFFD", async () => {
		const body = new TextEncoder().encode(`${"x".repeat(4095)}é`);
		stubResponse(new Response(body, { status: 500 }));

		const err = await sendPushNotification(subscription(), payload, vapid).catch((e) => e);
		expect(err.body).toBe("x".repeat(4095));
	});

	it("gives an empty body for an error response that has none", async () => {
		stubResponse(new Response(null, { status: 503 }));

		const err = await sendPushNotification(subscription(), payload, vapid).catch((e) => e);
		expect(err).toBeInstanceOf(WebPushError);
		expect(err.body).toBe("");
	});

	it("returns once a 201 arrives, without waiting on a body that never ends", async () => {
		let cancelled = false;
		const hanging = new ReadableStream<Uint8Array>({
			cancel: () => {
				cancelled = true;
			},
		});
		stubResponse(new Response(hanging, { status: 201 }));

		await expect(sendPushNotification(subscription(), payload, vapid)).resolves.toBe(true);
		expect(cancelled).toBe(true);
	});

	it("refuses a redirect instead of posting to wherever it points", async () => {
		const mock = stubFetch(307, "Temporary Redirect", { Location: "http://169.254.169.254/" });
		const err = await sendPushNotification(subscription(), payload, vapid).catch((e) => e);
		expect((mock.mock.calls[0][1] as RequestInit).redirect).toBe("manual");
		expect(err).toBeInstanceOf(WebPushError);
		expect(err.statusCode).toBe(307);
	});

	it("keeps the status and Retry-After of an error whose body stalls until the timeout", async () => {
		stubStalledResponse({ status: 429, headers: { "Retry-After": "60" } });
		const err = await sendPushNotification(subscription(), payload, vapid, {
			timeoutMs: 20,
		}).catch((e) => e);
		expect(err).toBeInstanceOf(WebPushError);
		expect(err).toMatchObject({ statusCode: 429, retryAfterMs: 60000, body: "partial" });
	});

	it("throws WebPushError with the status on other server errors", async () => {
		stubFetch(500, "Internal Server Error");
		const err = await sendPushNotification(subscription(), payload, vapid).catch((e) => e);
		expect(err).toBeInstanceOf(WebPushError);
		expect(err.statusCode).toBe(500);
		expect(err.retryAfter).toBeNull();
		expect(err.retryAfterMs).toBeNull();
		expect(err.message).toMatch(/Push service error: 500/);
	});

	it("carries Retry-After through on non-429 errors too", async () => {
		stubFetch(503, "Service Unavailable", { "Retry-After": "30" });
		const err = await sendPushNotification(subscription(), payload, vapid).catch((e) => e);
		expect(err).toBeInstanceOf(WebPushError);
		expect(err).toMatchObject({ statusCode: 503, retryAfter: "30", retryAfterMs: 30000 });
	});

	it("parses an HTTP-date Retry-After into milliseconds from now", async () => {
		stubFetch(503, "Service Unavailable", {
			"Retry-After": new Date(Date.now() + 60000).toUTCString(),
		});
		const err = await sendPushNotification(subscription(), payload, vapid).catch((e) => e);
		// toUTCString drops sub-second precision, so allow up to a second of slack.
		expect(err.retryAfterMs).toBeGreaterThan(55000);
		expect(err.retryAfterMs).toBeLessThanOrEqual(60000);
	});

	it("clamps an HTTP-date Retry-After in the past to zero", async () => {
		stubFetch(503, "Service Unavailable", {
			"Retry-After": new Date(Date.now() - 60000).toUTCString(),
		});
		const err = await sendPushNotification(subscription(), payload, vapid).catch((e) => e);
		expect(err.retryAfterMs).toBe(0);
	});

	it.each(["soonish", "-5", "1.5", "retry 1"])(
		"keeps the raw header but a null retryAfterMs when Retry-After is %s",
		async (retryAfter) => {
			stubFetch(429, "Too Many Requests", { "Retry-After": retryAfter });
			const err = await sendPushNotification(subscription(), payload, vapid).catch((e) => e);
			expect(err.retryAfter).toBe(retryAfter);
			expect(err.retryAfterMs).toBeNull();
		},
	);

	it.each([
		["thousands of years in seconds", "99999999999"],
		["more digits than a number holds", "9".repeat(400)],
		["a date in the year 9999", "Fri, 31 Dec 9999 23:59:59 GMT"],
	])("caps retryAfterMs at what setTimeout takes when Retry-After is %s", (_, retryAfter) => {
		const err = new WebPushError("rate limited", 429, "", ENDPOINT, retryAfter);
		expect(err.retryAfterMs).toBe(2 ** 31 - 1);
	});
});

describe("sendPushNotification — abort & timeout", () => {
	it("attaches an abort signal with the default timeout to every request", async () => {
		const mock = stubFetch(201);
		await sendPushNotification(subscription(), payload, vapid);
		const init = mock.mock.calls[0][1] as RequestInit;
		expect(init.signal).toBeInstanceOf(AbortSignal);
		expect(init.signal?.aborted).toBe(false);
	});

	it("rejects when the caller's signal is already aborted", async () => {
		const mock = vi.fn<(input: string | URL | Request, init?: RequestInit) => Promise<Response>>(
			async (_input, init) => {
				if (init?.signal?.aborted) {
					throw new DOMException("This operation was aborted", "AbortError");
				}
				return new Response("", { status: 201 });
			},
		);
		vi.stubGlobal("fetch", mock);

		const controller = new AbortController();
		controller.abort();
		await expect(
			sendPushNotification(subscription(), payload, vapid, { signal: controller.signal }),
		).rejects.toThrow(/aborted/i);
	});

	it.each([0, -1, 3e9, Number.NaN])(
		"rejects timeoutMs %s before sending, since AbortSignal.timeout takes at most 2^31 - 1 ms",
		async (timeoutMs) => {
			const mock = stubFetch(201);
			await expect(
				sendPushNotification(subscription(), payload, vapid, { timeoutMs }),
			).rejects.toThrow("timeoutMs must be from 1 to 2147483647 milliseconds");
			expect(mock).not.toHaveBeenCalled();
		},
	);

	it("rounds a fractional timeoutMs up, where Node's AbortSignal.timeout would throw", async () => {
		const mock = stubFetch(201);
		await expect(
			sendPushNotification(subscription(), payload, vapid, { timeoutMs: 1500.5 }),
		).resolves.toBe(true);
		expect(mock).toHaveBeenCalledTimes(1);
	});

	it("accepts the largest timeoutMs AbortSignal.timeout honours", async () => {
		const mock = stubFetch(201);
		await sendPushNotification(subscription(), payload, vapid, { timeoutMs: 2 ** 31 - 1 });
		expect((mock.mock.calls[0][1] as RequestInit).signal?.aborted).toBe(false);
	});
});

describe("sendPushNotification — options", () => {
	it("passes a custom ttl to the TTL header", async () => {
		const mock = stubFetch(201);
		await sendPushNotification(subscription(), payload, vapid, { ttl: 3600 });
		expect(headersOf(mock).TTL).toBe("3600");
	});

	it("passes ttl 0 (deliver-now-or-drop, RFC 8030 §5.2) through as TTL: 0", async () => {
		const mock = stubFetch(201);
		await sendPushNotification(subscription(), payload, vapid, { ttl: 0 });
		expect(headersOf(mock).TTL).toBe("0");
	});

	it("rounds a fractional ttl down to whole delta-seconds", async () => {
		const mock = stubFetch(201);
		await sendPushNotification(subscription(), payload, vapid, { ttl: 59.9 });
		expect(headersOf(mock).TTL).toBe("59");
	});

	it.each([-1, Number.NaN, 1e21])(
		"rejects ttl %s before sending: TTL is delta-seconds (RFC 8030 §5.2)",
		async (ttl) => {
			const mock = stubFetch(201);
			await expect(sendPushNotification(subscription(), payload, vapid, { ttl })).rejects.toThrow(
				"ttl must be a number of seconds, 0 or more",
			);
			expect(mock).not.toHaveBeenCalled();
		},
	);

	it("logs the response via logger.debug", async () => {
		stubFetch(201);
		const debug = vi.fn<(message: string, data?: Record<string, unknown>) => void>();
		await sendPushNotification(subscription(), payload, vapid, { logger: { debug } });
		expect(debug).toHaveBeenCalledWith("Push response", expect.objectContaining({ status: 201 }));
	});

	it("logs the message location and the ttl the push service kept", async () => {
		const location = `https://push.example/message/${"m".repeat(80)}`;
		stubFetch(201, "Created", { Location: location, TTL: "60" });
		const debug = vi.fn<(message: string, data?: Record<string, unknown>) => void>();
		await sendPushNotification(subscription(), payload, vapid, { ttl: 3600, logger: { debug } });
		expect(debug).toHaveBeenCalledWith(
			"Push response",
			expect.objectContaining({ location: location.slice(0, 50), ttl: 60 }),
		);
	});

	it("logs a missing location and ttl as null", async () => {
		stubFetch(201);
		const debug = vi.fn<(message: string, data?: Record<string, unknown>) => void>();
		await sendPushNotification(subscription(), payload, vapid, { logger: { debug } });
		expect(debug).toHaveBeenCalledWith(
			"Push response",
			expect.objectContaining({ location: null, ttl: null }),
		);
	});

	it.each([
		{ status: 201, delivered: true },
		{ status: 410, delivered: false },
	])(
		"resolves $delivered for a $status whose body stalls while a logger waits for it",
		async ({ status, delivered }) => {
			stubStalledResponse({ status });
			const debug = vi.fn<(message: string, data?: Record<string, unknown>) => void>();
			await expect(
				sendPushNotification(subscription(), payload, vapid, { timeoutMs: 20, logger: { debug } }),
			).resolves.toBe(delivered);
			expect(debug).toHaveBeenCalledWith(
				"Push response",
				expect.objectContaining({ status, body: "partial" }),
			);
		},
	);

	it("resolves true for a delivered send even when the logger throws", async () => {
		stubFetch(201);
		const debug = vi.fn<() => void>().mockImplementation(() => {
			throw new Error("log sink unavailable");
		});
		await expect(
			sendPushNotification(subscription(), payload, vapid, { logger: { debug } }),
		).resolves.toBe(true);
	});

	it.each([
		{ form: "padded", reformat: (key: string) => `${key}=` },
		{
			form: "in the standard base64 alphabet",
			reformat: (key: string) => key.replaceAll("-", "+").replaceAll("_", "/"),
		},
		{
			form: "wrapped onto two lines",
			reformat: (key: string) => `${key.slice(0, 76)}\n${key.slice(76)}`,
		},
	])("sends a VAPID public key $form as unpadded base64url", async ({ reformat }) => {
		const mock = stubFetch(201);
		await sendPushNotification(subscription(), payload, {
			...vapid,
			publicKey: reformat(vapid.publicKey),
		});
		expect(headersOf(mock).Authorization.split("k=")[1]).toBe(vapid.publicKey);
	});

	it("keeps the VAPID JWT expiry within 24h even for a long message ttl", async () => {
		const mock = stubFetch(201);
		const now = Math.floor(Date.now() / 1000);
		await sendPushNotification(subscription(), payload, vapid, { ttl: 30 * 86400 });

		// A JWT exp > 24h from now is rejected (401) by real push services; the
		// TTL header is independent of it.
		expect(vapidClaimsOf(mock).exp).toBeLessThanOrEqual(now + 86400);
		expect(headersOf(mock).TTL).toBe(String(30 * 86400));
	});

	it("honors a custom vapidExpiration", async () => {
		const mock = stubFetch(201);
		const before = Math.floor(Date.now() / 1000);
		await sendPushNotification(subscription(), payload, vapid, { vapidExpiration: 3600 });
		const after = Math.floor(Date.now() / 1000);
		const claims = vapidClaimsOf(mock);
		expect(claims.exp).toBeGreaterThanOrEqual(before + 3600);
		expect(claims.exp).toBeLessThanOrEqual(after + 3600);
	});

	it("rejects a vapidExpiration over 24 hours", async () => {
		stubFetch(201);
		await expect(
			sendPushNotification(subscription(), payload, vapid, { vapidExpiration: 90000 }),
		).rejects.toThrow("VAPID JWT expiration must be a whole number of seconds from 1 to 86400");
	});

	it("sets Urgency and Topic headers when provided", async () => {
		const mock = stubFetch(201);
		await sendPushNotification(subscription(), payload, vapid, {
			urgency: "high",
			topic: "chat-42",
		});
		const h = headersOf(mock);
		expect(h.Urgency).toBe("high");
		expect(h.Topic).toBe("chat-42");
	});

	it("rejects an urgency RFC 8030 doesn't define without sending", async () => {
		const mock = stubFetch(201);
		const urgency = "critical" as unknown as "high";
		await expect(sendPushNotification(subscription(), payload, vapid, { urgency })).rejects.toThrow(
			'urgency must be "very-low", "low", "normal" or "high"',
		);
		expect(mock).not.toHaveBeenCalled();
	});

	it.each(["very-low", "low", "normal", "high"] as const)("accepts urgency %s", async (urgency) => {
		const mock = stubFetch(201);
		await sendPushNotification(subscription(), payload, vapid, { urgency });
		expect(headersOf(mock).Urgency).toBe(urgency);
	});

	it("omits Urgency and Topic headers when not provided", async () => {
		const mock = stubFetch(201);
		await sendPushNotification(subscription(), payload, vapid);
		const h = headersOf(mock);
		expect(h.Urgency).toBeUndefined();
		expect(h.Topic).toBeUndefined();
	});

	it("rejects a topic longer than 32 characters", async () => {
		stubFetch(201);
		await expect(
			sendPushNotification(subscription(), payload, vapid, { topic: "a".repeat(33) }),
		).rejects.toThrow("Topic must be 1-32 URL-safe base64 characters");
	});

	it("accepts a topic at the 32-character limit", async () => {
		const mock = stubFetch(201);
		const topic = "a".repeat(32);
		await sendPushNotification(subscription(), payload, vapid, { topic });
		expect(headersOf(mock).Topic).toBe(topic);
	});

	it("rejects a topic with characters outside URL-safe base64", async () => {
		stubFetch(201);
		await expect(
			sendPushNotification(subscription(), payload, vapid, { topic: "a+b" }),
		).rejects.toThrow("Topic must be 1-32 URL-safe base64 characters");
	});
});

describe("topicFromString", () => {
	it("derives the first 32 base64url characters of the input's SHA-256 digest", async () => {
		expect(await topicFromString("message:123")).toBe("uqkbz5Y5Svz-VgXW4JtCYTQwSYwEcyOL");
	});

	it("always yields a topic sendPushNotification accepts", async () => {
		const mock = stubFetch(201);
		const topic = await topicFromString(`group_mention:${"x".repeat(200)} + spaces / 🎉`);
		await sendPushNotification(subscription(), payload, vapid, { topic });
		expect(headersOf(mock).Topic).toBe(topic);
		expect(topic).toMatch(/^[A-Za-z0-9\-_]{32}$/);
	});

	it("hashes input that is already a valid topic rather than passing it through", async () => {
		const topic = await topicFromString("chat-42");
		expect(topic).not.toBe("chat-42");
		expect(topic).toMatch(/^[A-Za-z0-9\-_]{32}$/);
	});

	it("gives distinct topics to inputs that would collide under truncation", async () => {
		const prefix = `message:${"9".repeat(40)}`;
		expect(await topicFromString(`${prefix}1`)).not.toBe(await topicFromString(`${prefix}2`));
	});
});

describe("sendPushNotification — payload forms", () => {
	it("sends a rawPayload string verbatim, not JSON-wrapped", async () => {
		const mock = stubFetch(201);
		await sendPushNotification(subscription(), rawPayload('{"custom":"shape"}'), vapid);

		const body = new Uint8Array((mock.mock.calls[0][1] as RequestInit).body as ArrayBuffer);
		const plaintext = await decryptAes128gcm(body, client);
		expect(new TextDecoder().decode(plaintext)).toBe('{"custom":"shape"}');
	});

	it("sends rawPayload bytes byte-for-byte", async () => {
		const mock = stubFetch(201);
		const bytes = crypto.getRandomValues(new Uint8Array(64));
		await sendPushNotification(subscription(), rawPayload(bytes), vapid);

		const body = new Uint8Array((mock.mock.calls[0][1] as RequestInit).body as ArrayBuffer);
		expect(await decryptAes128gcm(body, client)).toEqual(bytes);
	});

	it("holds a raw payload to the same single-record limit, in UTF-8 bytes", async () => {
		stubFetch(201);
		await expect(
			sendPushNotification(subscription(), rawPayload("a".repeat(3993)), vapid),
		).resolves.toBe(true);
		await expect(
			sendPushNotification(subscription(), rawPayload("a".repeat(3994)), vapid),
		).rejects.toThrow(/^Payload too large/);
	});

	it("accepts a title-only payload: body is optional, as in the Notification API", async () => {
		const mock = stubFetch(201);
		await sendPushNotification(subscription(), { title: "Hi" }, vapid);

		const body = new Uint8Array((mock.mock.calls[0][1] as RequestInit).body as ArrayBuffer);
		const plaintext = await decryptAes128gcm(body, client);
		expect(new TextDecoder().decode(plaintext)).toBe('{"title":"Hi"}');
	});
});

describe("WebPushError — safe serialization", () => {
	it("keeps the endpoint readable but out of the fields a logger copies", () => {
		const err = new WebPushError("Push service error: 500", 500, "", ENDPOINT);
		expect(err.endpoint).toBe(ENDPOINT);
		expect(Object.getOwnPropertyNames(err)).not.toContain("endpoint");
		expect(JSON.stringify({ ...err })).not.toContain(ENDPOINT);
	});

	it("truncates the capability-URL endpoint and the body when JSON-serialized", () => {
		const endpoint = `https://push.example/${"x".repeat(100)}`;
		const err = new WebPushError("Push service error: 500", 500, "b".repeat(500), endpoint, "120");

		expect(err.endpoint).toBe(endpoint);
		const json = JSON.parse(JSON.stringify(err)) as Record<string, unknown>;
		expect(json.endpoint).toBe(endpoint.slice(0, 50));
		expect(json.body).toBe("b".repeat(200));
		expect(json).toMatchObject({
			name: "WebPushError",
			message: "Push service error: 500",
			statusCode: 500,
			retryAfter: "120",
			retryAfterMs: 120000,
		});
	});
});

describe("sendPushNotification — payload size & validation", () => {
	// JSON overhead of {"title":"","body":"..."} with unescaped ASCII body.
	const OVERHEAD = new TextEncoder().encode(JSON.stringify({ title: "", body: "" })).length;

	it("accepts a payload at the single-record limit (3993 plaintext bytes)", async () => {
		stubFetch(201);
		const body = "a".repeat(3993 - OVERHEAD);
		await expect(sendPushNotification(subscription(), { title: "", body }, vapid)).resolves.toBe(
			true,
		);
	});

	it("measures the limit in UTF-8 bytes, not characters", async () => {
		stubFetch(201);
		const emoji = "🍉".repeat(100); // 100 characters, 400 UTF-8 bytes
		const room = 3993 - OVERHEAD - new TextEncoder().encode(emoji).length;
		const body = emoji + "a".repeat(room);
		await expect(sendPushNotification(subscription(), { title: "", body }, vapid)).resolves.toBe(
			true,
		);
		await expect(
			sendPushNotification(subscription(), { title: "", body: `${body}a` }, vapid),
		).rejects.toThrow(/^Payload too large/);
	});

	it("rejects a payload past the single-record limit", async () => {
		stubFetch(201);
		const body = "a".repeat(3994 - OVERHEAD);
		await expect(sendPushNotification(subscription(), { title: "", body }, vapid)).rejects.toThrow(
			/^Payload too large: \d+ bytes exceeds the 3993-byte single-record limit$/,
		);
	});

	it("rejects its own VAPID config with a plain Error, not an InvalidSubscriptionError", async () => {
		stubFetch(201);
		const error = await sendPushNotification(subscription(), payload, {
			...vapid,
			subject: "not a contact",
		}).catch((caught: unknown) => caught);
		expect(error).toBeInstanceOf(Error);
		expect(error).not.toBeInstanceOf(InvalidSubscriptionError);
	});

	// A TypeError must mean the network alone, so callers can retry on it safely.
	it.each([
		{
			problem: "a malformed endpoint URL",
			makeSubscription: (): PushSubscriptionData => ({
				endpoint: "not a url",
				keys: { p256dh: client.p256dh, auth: client.auth },
			}),
			message: "Invalid subscription endpoint: not a URL",
		},
		{
			problem: "an endpoint with a username and password",
			makeSubscription: (): PushSubscriptionData => ({
				...subscription(),
				endpoint: "https://user:secret@fcm.googleapis.com/fcm/send/abc",
			}),
			message: "Invalid subscription endpoint: must not contain a username or password",
		},
		{
			problem: "a null subscription",
			makeSubscription: () => null as unknown as PushSubscriptionData,
			message: "Invalid subscription: not an object",
		},
		{
			problem: "missing keys",
			makeSubscription: () => ({ endpoint: ENDPOINT }) as unknown as PushSubscriptionData,
			message: "Invalid subscription: missing its p256dh or auth key",
		},
		{
			problem: "a p256dh key that isn't base64url",
			makeSubscription: (): PushSubscriptionData => ({
				endpoint: ENDPOINT,
				keys: { p256dh: "not*base64", auth: client.auth },
			}),
			message: "Invalid subscription p256dh key: not URL-safe base64",
		},
		{
			problem: "a p256dh key that isn't a point on the curve",
			makeSubscription: (): PushSubscriptionData => {
				const offCurve = new Uint8Array(65);
				offCurve[0] = 0x04;
				return {
					endpoint: ENDPOINT,
					keys: { p256dh: uint8ArrayToUrlBase64(offCurve), auth: client.auth },
				};
			},
			message: "Invalid subscription p256dh key: not a point on the P-256 curve",
		},
	])(
		"rejects $problem with an InvalidSubscriptionError, not a TypeError or DOMException",
		async ({ makeSubscription, message }) => {
			stubFetch(201);
			const error = await sendPushNotification(makeSubscription(), payload, vapid).catch(
				(caught: unknown) => caught,
			);
			expect(error).toBeInstanceOf(InvalidSubscriptionError);
			expect((error as Error).name).toBe("InvalidSubscriptionError");
			expect(error).not.toBeInstanceOf(TypeError);
			expect(error).not.toBeInstanceOf(DOMException);
			expect((error as Error).message).toBe(message);
		},
	);

	it("rejects a non-https endpoint without fetching it (RFC 8030 §3)", async () => {
		const mock = stubFetch(201);
		const bad: PushSubscriptionData = {
			endpoint: "http://push.example/insecure",
			keys: { p256dh: client.p256dh, auth: client.auth },
		};
		await expect(sendPushNotification(bad, payload, vapid)).rejects.toThrow(
			"Invalid subscription endpoint: must be an https: URL (RFC 8030 §3)",
		);
		expect(mock).not.toHaveBeenCalled();
	});

	it("rejects an invalid p256dh key with a clear error", async () => {
		stubFetch(201);
		const bad: PushSubscriptionData = {
			endpoint: ENDPOINT,
			keys: { p256dh: uint8ArrayToUrlBase64(new Uint8Array(10)), auth: client.auth },
		};
		await expect(sendPushNotification(bad, payload, vapid)).rejects.toThrow(
			"Invalid subscription p256dh key: expected a 65-byte uncompressed P-256 public key",
		);
	});

	it("rejects a too-short auth secret with a clear error", async () => {
		stubFetch(201);
		const bad: PushSubscriptionData = {
			endpoint: ENDPOINT,
			keys: { p256dh: client.p256dh, auth: uint8ArrayToUrlBase64(new Uint8Array(8)) },
		};
		await expect(sendPushNotification(bad, payload, vapid)).rejects.toThrow(
			"Invalid subscription auth secret: expected at least 16 bytes",
		);
	});
});

describe("encryptPayload — round-trip across payload sizes", () => {
	// 0 and 1 pin the padding delimiter, 3992/3993 the single-record boundary;
	// random binary bytes rule out any ASCII/JSON assumption in the record path.
	it.each([0, 1, 1337, 3992, 3993])("round-trips a %i-byte random payload", async (size) => {
		const plaintext = crypto.getRandomValues(new Uint8Array(size));
		const body = await encryptPayload(plaintext, client.p256dh, client.auth);
		expect(await decryptAes128gcm(body, client)).toEqual(plaintext);
	});
});

describe("isPushServiceEndpoint", () => {
	it.each([
		"https://fcm.googleapis.com/fcm/send/abc",
		"https://wns2-par02p.notify.windows.com/w/?token=abc",
		"https://updates.push.services.mozilla.com/wpush/v2/abc",
		"https://web.push.apple.com/abc",
	])("accepts %s", (endpoint) => {
		expect(isPushServiceEndpoint(endpoint)).toBe(true);
	});

	it.each([
		["an internal host", "https://internal-service.local/hooks"],
		["plain http", "http://fcm.googleapis.com/fcm/send/abc"],
		["a lookalike suffix", "https://fcm.googleapis.com.evil.example/abc"],
		["a lookalike prefix", "https://evilfcm.googleapis.com/abc"],
		["a port", "https://fcm.googleapis.com:25/fcm/send/abc"],
		["a username", "https://user@fcm.googleapis.com/fcm/send/abc"],
		["a password", "https://:secret@fcm.googleapis.com/fcm/send/abc"],
		["something that isn't a URL", "not a url"],
	])("rejects %s", (_, endpoint) => {
		expect(isPushServiceEndpoint(endpoint)).toBe(false);
	});
});
