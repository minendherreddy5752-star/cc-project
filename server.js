const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const ROOT_DIR = __dirname;
const PUBLIC_DIR = path.join(ROOT_DIR, "public");
const DATA_DIR = path.join(ROOT_DIR, "data");
const TMP_DIR = path.join(DATA_DIR, "tmp");
const USERS_DB_PATH = path.join(DATA_DIR, "users.db");
const HOST = "127.0.0.1";
const PORT = Number.parseInt(process.env.PORT || "8080", 10);
const MAX_BODY_BYTES = 25 * 1024 * 1024;
const AUTH_SALT_SIZE = 16;
const HASH_SIZE = 32;
const DES_KEY_SIZE = 8;
const DES_IV_SIZE = 8;
const PASSWORD_HASH_ROUNDS = 5000;
const OUTER_MAGIC = Buffer.from("STEGDES1", "ascii");
const INNER_MAGIC = Buffer.from("MSG1", "ascii");

const sessions = new Map();

const MIME_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".txt": "text/plain; charset=utf-8"
};

function ensureDirectories() {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.mkdirSync(TMP_DIR, { recursive: true });
    if (!fs.existsSync(USERS_DB_PATH)) {
        fs.writeFileSync(USERS_DB_PATH, "", "utf8");
    }
}

function pruneSessions() {
    const cutoff = Date.now() - (12 * 60 * 60 * 1000);

    for (const [sid, session] of sessions.entries()) {
        if (session.createdAt < cutoff) {
            sessions.delete(sid);
        }
    }
}

function parseCookies(req) {
    const header = req.headers.cookie || "";
    const cookies = {};

    for (const pair of header.split(";")) {
        const trimmed = pair.trim();
        if (!trimmed) {
            continue;
        }

        const separatorIndex = trimmed.indexOf("=");
        if (separatorIndex === -1) {
            continue;
        }

        const key = trimmed.slice(0, separatorIndex).trim();
        const value = trimmed.slice(separatorIndex + 1).trim();
        cookies[key] = decodeURIComponent(value);
    }

    return cookies;
}

function getSession(req) {
    pruneSessions();
    const cookies = parseCookies(req);
    const sid = cookies.sid;

    if (!sid || !sessions.has(sid)) {
        return null;
    }

    return { sid, ...sessions.get(sid) };
}

function createSession(username) {
    const sid = crypto.randomBytes(24).toString("hex");
    sessions.set(sid, { username, createdAt: Date.now() });
    return sid;
}

function clearSession(req) {
    const session = getSession(req);
    if (session) {
        sessions.delete(session.sid);
    }
}

function setSessionCookie(res, sid) {
    res.setHeader("Set-Cookie", `sid=${encodeURIComponent(sid)}; HttpOnly; SameSite=Lax; Path=/`);
}

function clearSessionCookie(res) {
    res.setHeader("Set-Cookie", "sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
    const body = JSON.stringify(payload);

    res.writeHead(statusCode, {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Length": Buffer.byteLength(body),
        "Cache-Control": "no-store",
        ...extraHeaders
    });
    res.end(body);
}

function sendText(res, statusCode, text, extraHeaders = {}) {
    res.writeHead(statusCode, {
        "Content-Type": "text/plain; charset=utf-8",
        "Content-Length": Buffer.byteLength(text),
        "Cache-Control": "no-store",
        ...extraHeaders
    });
    res.end(text);
}

function parseJsonBody(req) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let total = 0;

        req.on("data", (chunk) => {
            total += chunk.length;
            if (total > MAX_BODY_BYTES) {
                reject(new Error("Request is too large."));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });

        req.on("end", () => {
            try {
                const raw = Buffer.concat(chunks).toString("utf8");
                resolve(raw ? JSON.parse(raw) : {});
            } catch (error) {
                reject(new Error("Invalid JSON body."));
            }
        });

        req.on("error", () => {
            reject(new Error("Unable to read request body."));
        });
    });
}

function sanitizeFileName(name, fallback) {
    const cleaned = (name || fallback)
        .replace(/[^a-zA-Z0-9._-]/g, "_")
        .replace(/_+/g, "_")
        .replace(/^_+|_+$/g, "");

    return cleaned || fallback;
}

function readU16LE(buffer, offset) {
    return buffer.readUInt16LE(offset);
}

function readU32LE(buffer, offset) {
    return buffer.readUInt32LE(offset);
}

function writeU32LE(value) {
    const buffer = Buffer.alloc(4);
    buffer.writeUInt32LE(value, 0);
    return buffer;
}

function isValidUsername(username) {
    return /^[a-zA-Z0-9._-]{1,63}$/.test(username);
}

function sha256(buffer) {
    return crypto.createHash("sha256").update(buffer).digest();
}

function randomBytes(size) {
    return crypto.randomBytes(size);
}

function secureEquals(left, right) {
    if (left.length !== right.length) {
        return false;
    }
    return crypto.timingSafeEqual(left, right);
}

function setOddParity(value) {
    let parity = 0;
    let cursor = value;

    for (let index = 0; index < 8; index += 1) {
        parity ^= (cursor & 1);
        cursor >>= 1;
    }

    if (parity === 0) {
        return value ^ 1;
    }

    return value;
}

function deriveDesKey(password) {
    if (!password) {
        throw new Error("Password cannot be empty.");
    }

    const digest = sha256(Buffer.from(password, "utf8"));
    const key = Buffer.alloc(DES_KEY_SIZE);

    for (let index = 0; index < DES_KEY_SIZE; index += 1) {
        key[index] = setOddParity(digest[index]);
    }

    return key;
}

function computePasswordHash(salt, password) {
    if (!password) {
        throw new Error("Password cannot be empty.");
    }

    let hash = sha256(Buffer.concat([salt, Buffer.from(password, "utf8")]));

    for (let round = 1; round < PASSWORD_HASH_ROUNDS; round += 1) {
        hash = sha256(Buffer.concat([salt, hash]));
    }

    return hash;
}

function readUsers() {
    const raw = fs.readFileSync(USERS_DB_PATH, "utf8");

    return raw
        .split(/\r?\n/)
        .filter(Boolean)
        .map((line) => {
            const [username, saltHex, hashHex] = line.split(":");
            return { username, saltHex, hashHex };
        });
}

function registerUser(username, password) {
    if (!isValidUsername(username)) {
        throw new Error("Username must be 1-63 characters and use letters, numbers, ., _, or - only.");
    }

    if (!password) {
        throw new Error("Password cannot be empty.");
    }

    const users = readUsers();
    if (users.some((user) => user.username === username)) {
        throw new Error("That username already exists.");
    }

    const salt = randomBytes(AUTH_SALT_SIZE);
    const passwordHash = computePasswordHash(salt, password);
    const line = `${username}:${salt.toString("hex")}:${passwordHash.toString("hex")}\n`;

    fs.appendFileSync(USERS_DB_PATH, line, "utf8");
}

function authenticateUser(username, password) {
    if (!isValidUsername(username)) {
        throw new Error("Enter a valid username.");
    }

    if (!password) {
        throw new Error("Password cannot be empty.");
    }

    const user = readUsers().find((entry) => entry.username === username);
    if (!user) {
        throw new Error("User not found.");
    }

    const salt = Buffer.from(user.saltHex, "hex");
    const expectedHash = Buffer.from(user.hashHex, "hex");
    const computedHash = computePasswordHash(salt, password);

    if (!secureEquals(expectedHash, computedHash)) {
        throw new Error("Incorrect account password.");
    }
}

function encryptMessageWithPassword(password, plaintextBuffer) {
    if (!plaintextBuffer || plaintextBuffer.length === 0) {
        throw new Error("Secret message cannot be empty.");
    }

    const digest = sha256(plaintextBuffer);
    const inner = Buffer.concat([
        INNER_MAGIC,
        writeU32LE(plaintextBuffer.length),
        plaintextBuffer,
        digest
    ]);
    const iv = randomBytes(DES_IV_SIZE);
    const key = deriveDesKey(password);
    const cipher = crypto.createCipheriv("des-cbc", key, iv);
    const ciphertext = Buffer.concat([cipher.update(inner), cipher.final()]);

    return Buffer.concat([
        OUTER_MAGIC,
        writeU32LE(ciphertext.length),
        iv,
        ciphertext
    ]);
}

function decryptMessageWithPassword(password, payloadBuffer) {
    const minLength = OUTER_MAGIC.length + 4 + DES_IV_SIZE;
    if (!payloadBuffer || payloadBuffer.length < minLength) {
        throw new Error("Hidden data is incomplete or missing.");
    }

    if (!payloadBuffer.subarray(0, OUTER_MAGIC.length).equals(OUTER_MAGIC)) {
        throw new Error("This image does not contain a valid encrypted payload.");
    }

    const ciphertextLength = readU32LE(payloadBuffer, OUTER_MAGIC.length);
    const expectedLength = payloadBuffer.length - OUTER_MAGIC.length - 4 - DES_IV_SIZE;
    if (ciphertextLength !== expectedLength) {
        throw new Error("Encrypted payload length is invalid.");
    }

    const ivOffset = OUTER_MAGIC.length + 4;
    const iv = payloadBuffer.subarray(ivOffset, ivOffset + DES_IV_SIZE);
    const ciphertext = payloadBuffer.subarray(ivOffset + DES_IV_SIZE);
    const key = deriveDesKey(password);

    let plaintext;
    try {
        const decipher = crypto.createDecipheriv("des-cbc", key, iv);
        plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } catch {
        throw new Error("Unable to decrypt the message. Check the password and image.");
    }

    if (plaintext.length < INNER_MAGIC.length + 4 + HASH_SIZE) {
        throw new Error("Decrypted message is invalid.");
    }

    if (!plaintext.subarray(0, INNER_MAGIC.length).equals(INNER_MAGIC)) {
        throw new Error("Wrong password or corrupted hidden data.");
    }

    const messageLength = readU32LE(plaintext, INNER_MAGIC.length);
    const expectedMessageLength = plaintext.length - INNER_MAGIC.length - 4 - HASH_SIZE;
    if (messageLength !== expectedMessageLength) {
        throw new Error("Decrypted message length does not match.");
    }

    const messageStart = INNER_MAGIC.length + 4;
    const message = plaintext.subarray(messageStart, messageStart + messageLength);
    const digest = plaintext.subarray(messageStart + messageLength);

    if (!secureEquals(sha256(message), digest)) {
        throw new Error("Wrong password or hidden data has been tampered with.");
    }

    return message.toString("utf8");
}

function validateBmp(buffer) {
    if (!buffer || buffer.length < 54) {
        throw new Error("BMP file is too small.");
    }

    if (buffer[0] !== 0x42 || buffer[1] !== 0x4d) {
        throw new Error("Only BMP images are supported.");
    }

    const pixelOffset = readU32LE(buffer, 10);
    const dibSize = readU32LE(buffer, 14);
    const bitsPerPixel = readU16LE(buffer, 28);
    const compression = readU32LE(buffer, 30);

    if (dibSize < 40) {
        throw new Error("Unsupported BMP header format.");
    }

    if (bitsPerPixel !== 24) {
        throw new Error("Use a 24-bit BMP image for this project.");
    }

    if (compression !== 0) {
        throw new Error("Compressed BMP files are not supported.");
    }

    if (pixelOffset >= buffer.length) {
        throw new Error("BMP pixel data offset is invalid.");
    }

    return {
        pixelOffset,
        pixelCapacity: buffer.length - pixelOffset
    };
}

function embedBytes(carrier, startOffset, data) {
    const output = Buffer.from(carrier);

    for (let bitIndex = 0; bitIndex < data.length * 8; bitIndex += 1) {
        const bit = (data[bitIndex >> 3] >> (bitIndex & 7)) & 1;
        output[startOffset + bitIndex] = (output[startOffset + bitIndex] & 0xfe) | bit;
    }

    return output;
}

function extractBytes(carrier, startOffset, length) {
    const output = Buffer.alloc(length);

    for (let bitIndex = 0; bitIndex < length * 8; bitIndex += 1) {
        const bit = carrier[startOffset + bitIndex] & 1;
        output[bitIndex >> 3] |= (bit << (bitIndex & 7));
    }

    return output;
}

function hidePayloadInBmp(carrierBuffer, payloadBuffer) {
    const { pixelOffset, pixelCapacity } = validateBmp(carrierBuffer);
    const fullPayload = Buffer.concat([writeU32LE(payloadBuffer.length), payloadBuffer]);

    if ((fullPayload.length * 8) > pixelCapacity) {
        throw new Error(`Image is too small. Need ${fullPayload.length} bytes of capacity but only ${Math.floor(pixelCapacity / 8)} are available.`);
    }

    return embedBytes(carrierBuffer, pixelOffset, fullPayload);
}

function extractPayloadFromBmp(carrierBuffer) {
    const { pixelOffset, pixelCapacity } = validateBmp(carrierBuffer);

    if (pixelCapacity < 32) {
        throw new Error("Image is too small to contain hidden data.");
    }

    const lengthBuffer = extractBytes(carrierBuffer, pixelOffset, 4);
    const payloadLength = readU32LE(lengthBuffer, 0);

    if (payloadLength === 0) {
        throw new Error("No hidden payload was found in this image.");
    }

    if (((payloadLength + 4) * 8) > pixelCapacity) {
        throw new Error("Hidden payload length is invalid for this image.");
    }

    return extractBytes(carrierBuffer, pixelOffset + 32, payloadLength);
}

function buildOutputName(inputName) {
    const sanitized = sanitizeFileName(inputName, "carrier.bmp");
    const extension = path.extname(sanitized).toLowerCase();
    const base = extension ? sanitized.slice(0, -extension.length) : sanitized;
    return `${base || "carrier"}_hidden.bmp`;
}

function normalizeBmpName(name, fallback) {
    const sanitized = sanitizeFileName(name, fallback);
    const extension = path.extname(sanitized).toLowerCase();

    if (extension === ".bmp") {
        return sanitized;
    }

    const base = extension ? sanitized.slice(0, -extension.length) : sanitized;
    return `${base || "image"}.bmp`;
}

function toBufferFromBase64(base64) {
    if (typeof base64 !== "string" || !base64.trim()) {
        throw new Error("Image data is missing.");
    }

    const normalized = base64.includes(",") ? base64.split(",").pop() : base64;
    return Buffer.from(normalized, "base64");
}

async function removeIfExists(filePath) {
    try {
        await fs.promises.unlink(filePath);
    } catch (error) {
        if (error.code !== "ENOENT") {
            throw error;
        }
    }
}

function requireSession(req, res) {
    const session = getSession(req);

    if (!session) {
        sendJson(res, 401, { error: "Log in first to continue." });
        return null;
    }

    return session;
}

async function handleRegister(req, res) {
    const body = await parseJsonBody(req);
    const username = String(body.username || "").trim();
    const password = String(body.password || "");

    if (!username || !password) {
        sendJson(res, 400, { error: "Username and password are required." });
        return;
    }

    registerUser(username, password);

    const sid = createSession(username);
    sendJson(res, 200, { ok: true, username }, { "Set-Cookie": `sid=${encodeURIComponent(sid)}; HttpOnly; SameSite=Lax; Path=/` });
}

async function handleLogin(req, res) {
    const body = await parseJsonBody(req);
    const username = String(body.username || "").trim();
    const password = String(body.password || "");

    if (!username || !password) {
        sendJson(res, 400, { error: "Username and password are required." });
        return;
    }

    authenticateUser(username, password);

    const sid = createSession(username);
    sendJson(res, 200, { ok: true, username }, { "Set-Cookie": `sid=${encodeURIComponent(sid)}; HttpOnly; SameSite=Lax; Path=/` });
}

function handleSession(req, res) {
    const session = getSession(req);

    if (!session) {
        sendJson(res, 200, { authenticated: false });
        return;
    }

    sendJson(res, 200, {
        authenticated: true,
        username: session.username
    });
}

function handleLogout(req, res) {
    clearSession(req);
    sendJson(res, 200, { ok: true }, { "Set-Cookie": "sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0" });
}

async function handleEncrypt(req, res) {
    const session = requireSession(req, res);
    if (!session) {
        return;
    }

    const body = await parseJsonBody(req);
    const message = String(body.message || "");
    const encryptionPassword = String(body.encryptionPassword || "");
    const inputName = sanitizeFileName(body.fileName, "carrier.bmp");
    const outputName = normalizeBmpName(body.outputFileName, buildOutputName(inputName));

    if (!message.trim()) {
        sendJson(res, 400, { error: "Enter a secret message before encrypting." });
        return;
    }

    if (!encryptionPassword) {
        sendJson(res, 400, { error: "Enter an encryption password." });
        return;
    }

    const inputBuffer = toBufferFromBase64(body.fileBase64);
    if (inputBuffer.length === 0) {
        throw new Error("Selected image file is empty.");
    }

    const payloadBuffer = encryptMessageWithPassword(encryptionPassword, Buffer.from(message, "utf8"));
    const outputBuffer = hidePayloadInBmp(inputBuffer, payloadBuffer);

    sendJson(res, 200, {
        ok: true,
        username: session.username,
        fileName: outputName,
        fileBase64: outputBuffer.toString("base64")
    });
}

async function handleDecrypt(req, res) {
    const session = requireSession(req, res);
    if (!session) {
        return;
    }

    const body = await parseJsonBody(req);
    const encryptionPassword = String(body.encryptionPassword || "");
    const inputName = sanitizeFileName(body.fileName, "hidden.bmp");

    if (!encryptionPassword) {
        sendJson(res, 400, { error: "Enter the decryption password." });
        return;
    }

    const inputBuffer = toBufferFromBase64(body.fileBase64);
    if (inputBuffer.length === 0) {
        throw new Error("Selected image file is empty.");
    }

    const payloadBuffer = extractPayloadFromBmp(inputBuffer);
    const message = decryptMessageWithPassword(encryptionPassword, payloadBuffer);

    sendJson(res, 200, {
        ok: true,
        username: session.username,
        message
    });
}

async function serveStatic(req, res) {
    const url = new URL(req.url, "http://localhost");
    const requestPath = url.pathname === "/" ? "index.html" : url.pathname.replace(/^\/+/, "");
    const safePath = path.normalize(path.join(PUBLIC_DIR, requestPath));

    if (!safePath.startsWith(PUBLIC_DIR)) {
        sendText(res, 403, "Forbidden");
        return;
    }

    try {
        const fileBuffer = await fs.promises.readFile(safePath);
        const extension = path.extname(safePath).toLowerCase();
        const contentType = MIME_TYPES[extension] || "application/octet-stream";

        res.writeHead(200, {
            "Content-Type": contentType,
            "Content-Length": fileBuffer.length,
            "Cache-Control": extension === ".html" ? "no-store" : "public, max-age=300"
        });
        res.end(fileBuffer);
    } catch (error) {
        if (error.code === "ENOENT") {
            sendText(res, 404, "Not found");
            return;
        }

        sendText(res, 500, "Static file error");
    }
}

async function routeRequest(req, res) {
    try {
        if (req.method === "GET" && req.url === "/api/session") {
            handleSession(req, res);
            return;
        }

        if (req.method === "GET" && req.url === "/api/health") {
            sendJson(res, 200, { ok: true });
            return;
        }

        if (req.method === "POST" && req.url === "/api/register") {
            await handleRegister(req, res);
            return;
        }

        if (req.method === "POST" && req.url === "/api/login") {
            await handleLogin(req, res);
            return;
        }

        if (req.method === "POST" && req.url === "/api/logout") {
            handleLogout(req, res);
            return;
        }

        if (req.method === "POST" && req.url === "/api/encrypt") {
            await handleEncrypt(req, res);
            return;
        }

        if (req.method === "POST" && req.url === "/api/decrypt") {
            await handleDecrypt(req, res);
            return;
        }

        if (req.method === "GET") {
            await serveStatic(req, res);
            return;
        }

        sendJson(res, 405, { error: "Method not allowed." });
    } catch (error) {
        const message = error && error.message ? error.message : "Unexpected server error.";
        sendJson(res, 500, { error: message });
    }
}

ensureDirectories();

const server = http.createServer((req, res) => {
    routeRequest(req, res);
});

server.listen(PORT, HOST, () => {
    console.log(`Secure Steganography UI running at http://localhost:${PORT}`);
});
