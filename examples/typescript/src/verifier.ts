/**
 * \file verifier.ts
 *
 * \author angel.castillo
 *
 * Copyright 2026 Biglup Labs
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { DatabaseSync } from "node:sqlite";
import { parseArgs } from "node:util";

import { init, verifyPresentation } from "@biglup/twdiw-verify";
import type { PresentationResult } from "@biglup/twdiw-verify";

import { encode as encodeQr, toSvg } from "./qr.js";

/**
 * The largest body POST /response accepts, in bytes.
 */
const MAX_BODY_LENGTH = 65536;

/**
 * The number of seconds a state can be answered after its page was served.
 */
const STATE_LIFETIME = 300;

/**
 * The number of states the service remembers. Opening one more forgets the oldest.
 */
const MAX_STATES = 64;

/**
 * The number of milliseconds a client has to send its request before the connection is closed.
 */
const REQUEST_TIMEOUT = 10000;

/**
 * The number of rows GET /results lists.
 */
const RESULTS_LIMIT = 100;

/**
 * The number of rows the page lists.
 */
const PAGE_RESULTS_LIMIT = 10;

/**
 * The typ of the request object, which is also the subtype of its content type.
 */
const REQUEST_OBJECT_TYPE = "oauth-authz-req+jwt";

/**
 * The name the request gives for the party that asks for the data.
 */
const CLIENT_NAME = "twdiw-verify example verifier";

/**
 * The name the request gives for what the data is asked for.
 */
const SCENARIO = "Example";

/**
 * The sentence the request gives for why the data is asked for.
 */
const PURPOSE = "Demonstration of an offline verifier";

/**
 * The digits of base58 in the order a did:key uses.
 */
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/**
 * The prefix that says the bytes of a did:key are the text of a JSON Web Key.
 */
const JWK_MULTICODEC = Buffer.from([0xd1, 0xd6, 0x03]);

/**
 * The messages of the answers to a state or to a presentation, by status code.
 */
const STATUS_MESSAGES: Readonly<Record<number, string>> = {
  200: "success",
  400: "invalid presentation",
  404: "unknown state",
  409: "state already used"
};

/**
 * The tables of the database, as examples/SPEC.md fixes them.
 */
const SCHEMA = `
CREATE TABLE IF NOT EXISTS results (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  received_at INTEGER NOT NULL,
  state TEXT NOT NULL UNIQUE,
  valid INTEGER NOT NULL,
  error TEXT NOT NULL,
  error_code INTEGER NOT NULL,
  holder TEXT,
  credential_count INTEGER NOT NULL,
  document TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS claims (
  result_id INTEGER NOT NULL REFERENCES results (id),
  credential_index INTEGER NOT NULL,
  issuer TEXT NOT NULL,
  name TEXT NOT NULL,
  raw_value TEXT NOT NULL
);
`;

/**
 * The command line options examples/SPEC.md lists.
 */
interface Options {
  host: string;
  port: number;
  baseUrl: string | undefined;
  type: string;
  fields: string[];
  database: string;
  now: number | undefined;
  key: string | undefined;
}

/**
 * One request to a wallet, from the page that shows it to the presentation that answers it.
 */
interface Session {
  /**
   * The random name of the session, which the wallet sends back.
   */
  state: string;

  /**
   * The random value the presentation must carry.
   */
  nonce: string;

  /**
   * The time the session is forgotten, in seconds since the Unix epoch.
   */
  expiresAt: number;

  /**
   * The signed request the wallet fetches.
   */
  requestObject: string;

  /**
   * Whether a presentation was received for the session.
   */
  used: boolean;
}

/**
 * One claim of a stored result, with the members examples/SPEC.md gives it.
 */
interface StoredClaim {
  credential_index: number;
  issuer: string;
  name: string;
  raw_value: string;
}

/**
 * One stored result, with the members examples/SPEC.md gives GET /results.
 */
interface StoredResult {
  id: number;
  received_at: number;
  state: string;
  valid: boolean;
  error: string;
  error_code: number;
  holder: string | null;
  credential_count: number;
  document: string;
  claims: StoredClaim[];
}

/**
 * Writes the base58 text of some bytes.
 *
 * @param data The bytes.
 * @returns The text.
 */
function base58(data: Buffer): string {
  let value = BigInt(`0x${data.toString("hex")}`);
  let text = "";
  let zeros = 0;

  while (value > 0n) {
    text = BASE58_ALPHABET.charAt(Number(value % 58n)) + text;
    value /= 58n;
  }

  while (data[zeros] === 0) {
    zeros += 1;
  }

  return "1".repeat(zeros) + text;
}

/**
 * Gets the did:key of a key: the identifier that carries the public key as a JSON Web Key.
 *
 * @param privateKey The private key.
 * @returns The identifier, which is the client_id of the service.
 */
function didOf(privateKey: KeyObject): string {
  const { x, y } = createPublicKey(privateKey).export({ format: "jwk" });
  const jwk = JSON.stringify({ kty: "EC", crv: "P-256", x, y });

  return `did:key:z${base58(Buffer.concat([JWK_MULTICODEC, Buffer.from(jwk, "utf8")]))}`;
}

/**
 * Reads the private key of the service from a file.
 *
 * @param path The file, which holds a P-256 private key as a JSON Web Key.
 * @returns The private key.
 * @throws Error when the file cannot be read, when it does not hold such a key, or when a signature
 *         made with the private key does not verify with the public key of the file.
 */
function loadKey(path: string): KeyObject {
  const text = readFileSync(path, "utf8");
  let key: KeyObject | undefined;

  try {
    key = createPrivateKey({ key: JSON.parse(text), format: "jwk" });
  } catch {
    key = undefined;
  }

  const probe = Buffer.from("twdiw-verify", "ascii");

  if (
    key?.asymmetricKeyDetails?.namedCurve !== "prime256v1" ||
    !verify("sha256", probe, createPublicKey(key), sign("sha256", probe, key))
  ) {
    throw new Error("the key file does not hold a P-256 private key as a JSON Web Key");
  }

  return key;
}

/**
 * Signs a JSON Web Token with ES256.
 *
 * @param privateKey The key to sign with.
 * @param header The header.
 * @param payload The claims.
 * @returns The token in compact serialization.
 */
function signJwt(privateKey: KeyObject, header: object, payload: object): string {
  const encode = (value: object): string => Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
  const signingInput = `${encode(header)}.${encode(payload)}`;
  const signature = sign("sha256", Buffer.from(signingInput, "ascii"), {
    key: privateKey,
    dsaEncoding: "ieee-p1363"
  });

  return `${signingInput}.${signature.toString("base64url")}`;
}

/**
 * Builds the part of the request that says which credential and which of its fields are asked for.
 *
 * @param credentialType The credential type a wallet must hold.
 * @param fields The names of the fields to disclose.
 * @returns The presentation definition.
 */
function presentationDefinition(credentialType: string, fields: readonly string[]): object {
  const purpose = { client: CLIENT_NAME, terms_uri: "", scenario: SCENARIO, purpose: PURPOSE };
  const name = { org_tw_name: CLIENT_NAME, vc_name: credentialType };
  const constraints: object[] = [
    { filter: { contains: { const: credentialType }, type: "array" }, path: ["$.type"] }
  ];

  fields.forEach((field) => constraints.push({ path: [`$.credentialSubject.${field}`] }));

  return {
    id: credentialType,
    purpose: JSON.stringify(purpose),
    submission_requirements: [{ name: SCENARIO, rule: "all", from: "Group_1" }],
    input_descriptors: [
      {
        id: `${credentialType}_1`,
        name: JSON.stringify(name),
        group: ["Group_1"],
        constraints: { fields: constraints, limit_disclosure: "required" }
      }
    ]
  };
}

/**
 * Reads the form a wallet posts.
 *
 * @param body The body of the request.
 * @returns The fields, or undefined when the body is not UTF-8, when state, vp_token or
 *          presentation_submission is missing or given twice, or when state or vp_token is empty.
 */
function parseForm(body: Buffer): { state: string; vpToken: string } | undefined {
  let text: string;

  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body);
  } catch {
    return undefined;
  }

  const form = new URLSearchParams(`&${text}`);
  const state = form.get("state") ?? "";
  const vpToken = form.get("vp_token") ?? "";
  const names = ["state", "vp_token", "presentation_submission"];
  const once = names.every((name) => form.getAll(name).length === 1);

  return once && state !== "" && vpToken !== "" ? { state, vpToken } : undefined;
}

/**
 * Escapes a text for a page.
 *
 * @param text The text.
 * @returns The text with the characters HTML gives a meaning written as references.
 */
function escapeHtml(text: string): string {
  const references: Readonly<Record<string, string>> = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#x27;"
  };

  return text.replace(/[&<>"']/g, (character) => references[character] ?? character);
}

/**
 * What the service keeps between requests: its key, its sessions and its database.
 */
class Verifier {
  /**
   * The identifier of the service, which is the audience a presentation must be made for.
   */
  readonly clientId: string;

  /**
   * The address a wallet reaches the service at.
   */
  private readonly baseUrl: string;

  /**
   * The credential type the service asks for.
   */
  private readonly credentialType: string;

  /**
   * The names of the fields the service asks for.
   */
  private readonly fields: readonly string[];

  /**
   * The fixed clock, when one was given.
   */
  private readonly fixedNow: number | undefined;

  /**
   * The key the service signs its requests with.
   */
  private readonly privateKey: KeyObject;

  /**
   * The sessions the service remembers, by state, oldest first.
   */
  private readonly sessions = new Map<string, Session>();

  /**
   * The database the results are stored in.
   */
  private readonly database: DatabaseSync;

  /**
   * Opens the database and takes the key of the service.
   *
   * @param options The command line options.
   * @param baseUrl The address a wallet reaches the service at.
   */
  constructor(options: Options, baseUrl: string) {
    this.baseUrl = baseUrl;
    this.credentialType = options.type;
    this.fields = options.fields;
    this.fixedNow = options.now;
    this.privateKey =
      options.key === undefined
        ? generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey
        : loadKey(options.key);
    this.clientId = didOf(this.privateKey);
    this.database = new DatabaseSync(options.database);
    this.database.exec(SCHEMA);
  }

  /**
   * Gets the time of the service: the fixed clock when one was given, the clock of the system
   * otherwise.
   *
   * @returns The time in seconds since the Unix epoch.
   */
  now(): number {
    return this.fixedNow ?? Math.floor(Date.now() / 1000);
  }

  /**
   * Starts a session: makes a state and a nonce and signs the request a wallet fetches.
   *
   * @returns The session.
   */
  openSession(): Session {
    const state = randomBytes(32).toString("base64url");
    const nonce = randomBytes(32).toString("base64url");
    const expiresAt = this.now() + STATE_LIFETIME;
    const header = {
      alg: "ES256",
      typ: REQUEST_OBJECT_TYPE,
      kid: `${this.clientId}#${this.clientId.slice("did:key:".length)}`
    };
    const payload = {
      response_type: "vp_token",
      response_mode: "direct_post",
      client_id: this.clientId,
      response_uri: `${this.baseUrl}/response`,
      nonce,
      state,
      presentation_definition: presentationDefinition(this.credentialType, this.fields),
      client_metadata: { vp_formats: { jwt_vc: { alg: ["ES256"] }, jwt_vp: { alg: ["ES256"] } } },
      iss: this.clientId,
      aud: this.clientId,
      exp: expiresAt
    };
    const requestObject = signJwt(this.privateKey, header, payload);
    const session = { state, nonce, expiresAt, requestObject, used: false };
    const oldest = this.sessions.keys().next();

    if (this.sessions.size >= MAX_STATES && oldest.done !== true) {
      this.sessions.delete(oldest.value);
    }

    this.sessions.set(state, session);

    return session;
  }

  /**
   * Writes the link that makes a wallet fetch the request of a session.
   *
   * @param session The session.
   * @returns The link, which is what the QR code holds.
   */
  link(session: Session): string {
    const escape = (character: string): string => `%${character.charCodeAt(0).toString(16).toUpperCase()}`;
    const quote = (text: string): string => encodeURIComponent(text).replace(/[!'()*]/g, escape);
    const requestUri = `${this.baseUrl}/request/${session.state}`;

    return `modadigitalwallet://authorize?client_id=${quote(this.clientId)}&request_uri=${quote(requestUri)}`;
  }

  /**
   * Looks a state up and, when asked to, marks its session as used.
   *
   * @param state The state a request names.
   * @param use Whether the request is the presentation that answers the session.
   * @returns The session, or the status of the answer when there is none to give: 404 for a
   *          state that is unknown or expired and 409 for one that was already used.
   */
  findSession(state: string, use: boolean): Session | number {
    const now = this.now();

    for (const [key, session] of this.sessions) {
      if (session.expiresAt <= now) {
        this.sessions.delete(key);
      }
    }

    const session = this.sessions.get(state);

    if (session === undefined) {
      return 404;
    }

    if (session.used) {
      return 409;
    }

    session.used = use;

    return session;
  }

  /**
   * Verifies the presentation a wallet posted and stores the result.
   *
   * @param state The state of the form.
   * @param vpToken The presentation of the form.
   * @returns The status of the answer: 200 for a presentation that verified, 400 for one that
   *          did not, and what findSession gives for a state that cannot be answered.
   */
  receive(state: string, vpToken: string): number {
    const session = this.findSession(state, true);

    if (typeof session === "number") {
      return session;
    }

    const result = verifyPresentation(vpToken, {
      audience: this.clientId,
      nonce: session.nonce,
      now: this.now(),
      maxInputLength: MAX_BODY_LENGTH
    });

    this.store(session.state, result);

    return result.valid ? 200 : 400;
  }

  /**
   * Writes one row for a result and, when it is valid, one row for each disclosed claim.
   *
   * @param state The state of the session the presentation answered.
   * @param result What the library said about the presentation.
   */
  store(state: string, result: PresentationResult): void {
    const presentation = result.presentation();
    const credentials = presentation === null ? [] : presentation.credentials;
    const insertResult = this.database.prepare(
      "INSERT INTO results" +
        " (received_at, state, valid, error, error_code, holder, credential_count, document)" +
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    );
    const insertClaim = this.database.prepare(
      "INSERT INTO claims (result_id, credential_index, issuer, name, raw_value) VALUES (?, ?, ?, ?, ?)"
    );

    this.database.exec("BEGIN");

    try {
      const { lastInsertRowid } = insertResult.run(
        this.now(),
        state,
        result.valid ? 1 : 0,
        result.errorName,
        result.errorCode,
        presentation === null ? null : presentation.holder,
        credentials.length,
        result.jsonText()
      );

      credentials.forEach((credential, index) => {
        for (const claim of credential.claims) {
          insertClaim.run(lastInsertRowid, index, credential.issuer, claim.name, claim.rawValue);
        }
      });
      this.database.exec("COMMIT");
    } catch (error) {
      this.database.exec("ROLLBACK");

      throw error;
    }
  }

  /**
   * Reads the newest results and their claims from the database.
   *
   * @param limit The largest number of results to read.
   * @returns The results, newest first.
   */
  results(limit: number): StoredResult[] {
    const rows = this.database
      .prepare(
        "SELECT id, received_at, state, valid, error, error_code, holder, credential_count, document" +
          " FROM results ORDER BY id DESC LIMIT ?"
      )
      .all(limit);
    const selectClaims = this.database.prepare(
      "SELECT credential_index, issuer, name, raw_value FROM claims WHERE result_id = ? ORDER BY rowid"
    );

    return rows.map((row) => ({
      ...(row as unknown as StoredResult),
      valid: row["valid"] === 1,
      claims: selectClaims.all(row["id"] ?? null).map((claim) => ({ ...(claim as unknown as StoredClaim) }))
    }));
  }

  /**
   * Starts a session and writes the page that shows its link, its QR code and the recent results.
   *
   * @returns The page as HTML.
   */
  page(): string {
    const link = this.link(this.openSession());
    const rows = this.results(PAGE_RESULTS_LIMIT).map((result) => {
      const receivedAt = new Date(result.received_at * 1000).toISOString().slice(0, 19).replace("T", " ");
      const claims = result.claims.map((claim) => `${claim.name} = ${claim.raw_value}`).join(", ");
      const valid = result.valid ? "yes" : "no";
      const cells = [result.id, `${receivedAt} UTC`, valid, result.error, result.holder ?? "", claims];

      return `<tr>${cells.map((cell) => `<td>${escapeHtml(String(cell))}</td>`).join("")}</tr>`;
    });

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>twdiw-verify example verifier</title>
</head>
<body>
<h1>twdiw-verify example verifier</h1>
<p>A demonstration. It does not check whether an issuer is trusted or whether a credential was revoked.</p>
<p>Scan this code with the wallet, or open the link on the device that has it.
Load the page again for a new one.</p>
${toSvg(encodeQr(link))}
<p><a id="wallet-link" href="${escapeHtml(link)}">${escapeHtml(link)}</a></p>
<h2>Recent results</h2>
<table id="results">
<tr><th>Id</th><th>Received at</th><th>Valid</th><th>Error</th><th>Holder</th><th>Claims</th></tr>
${rows.join("\n")}
</table>
</body>
</html>
`;
  }
}

/**
 * Sends an answer and closes the connection.
 *
 * @param response The answer to write.
 * @param status The status code.
 * @param contentType The content type of the body.
 * @param body The body.
 */
function reply(response: ServerResponse, status: number, contentType: string, body: string): void {
  const data = Buffer.from(body, "utf8");

  response.writeHead(status, {
    "Content-Type": contentType,
    "Content-Length": data.length,
    "Cache-Control": "no-store",
    Connection: "close"
  });
  response.end(data);
}

/**
 * Sends the answer a wallet reads: a code, which is 0 for success, and a message.
 *
 * @param response The answer to write.
 * @param status The status code.
 * @param message The message.
 */
function replyJson(response: ServerResponse, status: number, message: string): void {
  reply(response, status, "application/json", JSON.stringify({ code: status === 200 ? 0 : status, message }));
}

/**
 * Answers POST /response: checks the framing, the size and the form, then verifies and stores.
 *
 * A body that ends before its declared length makes the request stream fail. The HTTP server of
 * Node answers such a request itself, so the failure is left to it and no state is touched.
 *
 * @param verifier The state of the service.
 * @param request The request.
 * @param response The answer to write.
 */
async function receive(
  verifier: Verifier,
  request: IncomingMessage,
  response: ServerResponse
): Promise<void> {
  const length = request.headers["content-length"];
  const contentType = (request.headers["content-type"] ?? "").split(";")[0]?.trim().toLowerCase();

  if (request.headers["transfer-encoding"] !== undefined) {
    replyJson(response, 400, "bad request");
  } else if (length === undefined) {
    replyJson(response, 411, "length required");
  } else if (!/^[0-9]+$/.test(length)) {
    replyJson(response, 400, "bad request");
  } else if (Number(length) > MAX_BODY_LENGTH) {
    replyJson(response, 413, "body too large");
  } else if (contentType !== "application/x-www-form-urlencoded") {
    replyJson(response, 415, "unsupported content type");
  } else {
    const chunks: Buffer[] = [];

    try {
      for await (const chunk of request) {
        chunks.push(chunk as Buffer);
      }
    } catch {
      return;
    }

    const form = parseForm(Buffer.concat(chunks));

    if (form === undefined) {
      replyJson(response, 400, "malformed form");
    } else {
      const status = verifier.receive(form.state, form.vpToken);

      replyJson(response, status, STATUS_MESSAGES[status] ?? "");
    }
  }
}

/**
 * Answers the requests of the paths examples/SPEC.md lists.
 *
 * @param verifier The state of the service.
 * @param request The request.
 * @param response The answer to write.
 */
async function handle(verifier: Verifier, request: IncomingMessage, response: ServerResponse): Promise<void> {
  const path = request.url ?? "";
  const method = request.method ?? "";
  const known = ["/", "/healthz", "/results", "/response"].includes(path) || path.startsWith("/request/");

  if (method === "GET" && path === "/") {
    reply(response, 200, "text/html; charset=utf-8", verifier.page());
  } else if (method === "GET" && path === "/healthz") {
    reply(response, 200, "application/json", JSON.stringify({ status: "ok" }));
  } else if (method === "GET" && path === "/results") {
    reply(response, 200, "application/json", JSON.stringify(verifier.results(RESULTS_LIMIT)));
  } else if (method === "GET" && path.startsWith("/request/")) {
    const session = verifier.findSession(path.slice("/request/".length), false);

    if (typeof session === "number") {
      replyJson(response, session, STATUS_MESSAGES[session] ?? "");
    } else {
      reply(response, 200, `application/${REQUEST_OBJECT_TYPE}`, session.requestObject);
    }
  } else if (method === "POST" && path === "/response") {
    await receive(verifier, request, response);
  } else if ((method === "GET" || method === "POST") && !known) {
    replyJson(response, 404, "not found");
  } else {
    replyJson(response, 405, "method not allowed");
  }
}

/**
 * Reads the command line options examples/SPEC.md lists.
 *
 * @returns The options.
 * @throws Error when an option is missing or has a value that cannot be used.
 */
function parseArguments(): Options {
  const { values } = parseArgs({
    options: {
      listen: { type: "string", default: "127.0.0.1:8080" },
      "base-url": { type: "string" },
      type: { type: "string" },
      field: { type: "string", multiple: true },
      database: { type: "string", default: "verifier.sqlite3" },
      now: { type: "string" },
      key: { type: "string" }
    }
  });
  const separator = values.listen.lastIndexOf(":");
  const host = values.listen.slice(0, Math.max(separator, 0));
  const port = values.listen.slice(separator + 1);

  if (host === "" || !/^[0-9]+$/.test(port)) {
    throw new Error("--listen must be HOST:PORT");
  }

  if (values.type === undefined || values.field === undefined) {
    throw new Error("--type and at least one --field are required");
  }

  if (values.now !== undefined && !/^-?[0-9]+$/.test(values.now)) {
    throw new Error("--now must be a whole number of seconds");
  }

  return {
    host,
    port: Number(port),
    baseUrl: values["base-url"],
    type: values.type,
    fields: values.field,
    database: values.database,
    now: values.now === undefined ? undefined : Number(values.now),
    key: values.key
  };
}

/**
 * Starts the service and serves until the process is stopped.
 *
 * @throws Error when an option, the key file, the database or the address cannot be used.
 */
async function main(): Promise<void> {
  const options = parseArguments();

  await init();

  const server = createServer({
    headersTimeout: REQUEST_TIMEOUT,
    requestTimeout: REQUEST_TIMEOUT,
    connectionsCheckingInterval: REQUEST_TIMEOUT / 10
  }).listen(options.port, options.host);

  await once(server, "listening");

  const address = `http://${options.host}:${(server.address() as AddressInfo).port}`;
  const verifier = new Verifier(options, (options.baseUrl ?? address).replace(/\/+$/, ""));

  server.on("request", (request, response) => {
    handle(verifier, request, response).catch((error: unknown) => {
      console.error(error);
      response.destroy();
    });
  });

  console.log(`Listening on ${address}`);
  console.log(`client_id: ${verifier.clientId}`);
}

main().catch((error: unknown) => {
  console.error(`error: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(2);
});
