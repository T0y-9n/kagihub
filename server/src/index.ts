import { existsSync, readFileSync, statSync } from "node:fs";
import { buildServer, errorOrigin } from "./app.js";
import { loadConfig } from "./config.js";
import { VaultDatabase } from "./database.js";

const config = loadConfig();
const [command, ...args] = process.argv.slice(2);
if (command === "bind-owner-signing-key") {
  const fingerprint = args.find(arg => arg.startsWith("--fingerprint="))?.slice("--fingerprint=".length);
  const candidatePath = args.find(arg => arg.startsWith("--candidate="))?.slice("--candidate=".length);
  try {
    if (args.length !== 2 || !fingerprint || !/^(?:[0-9a-f]{4}-){7}[0-9a-f]{4}$/i.test(fingerprint) || !candidatePath) {
      throw new Error("Usage: bind-owner-signing-key --fingerprint=<fingerprint> --candidate=<public-key.json>");
    }
    if (!existsSync(config.databasePath) || !statSync(config.databasePath).isFile()) throw new Error("The existing database was not found");
    const candidateFile = statSync(candidatePath);
    if (!candidateFile.isFile() || candidateFile.size > 4096) throw new Error("Invalid Owner signing candidate file");
    let candidate;
    try { candidate = JSON.parse(readFileSync(candidatePath, "utf8")); }
    catch { throw new Error("Invalid Owner signing candidate file"); }
    if (!candidate || candidate.format !== "key-vault-owner-signing-candidate" || candidate.version !== 1 ||
        Object.keys(candidate).length !== 6 || ![candidate.organizationId, candidate.userId, candidate.deviceId].every(id =>
          typeof id === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id))) {
      throw new Error("Invalid Owner signing candidate file");
    }
    const database = new VaultDatabase({ ...config, bootstrap: undefined });
    try {
      database.bindOwnerSigningKey(candidate.organizationId, candidate.userId, candidate.deviceId, candidate.signingKey, fingerprint);
    } finally {
      database.close();
    }
    process.stdout.write("Initial Owner signing key bound.\n");
    process.exit(0);
  } catch (error) {
    process.stderr.write(`${error instanceof Error && !("code" in error) ? error.message : "Owner signing key binding failed"}\n`);
    process.exit(1);
  }
}
if (command !== undefined) throw new Error("Unknown server command");
const app = await buildServer(config);

const shutdown = async () => {
  await app.close();
  process.exit(0);
};

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

try {
  await app.listen({ port: config.port, host: config.host });
} catch (error) {
  process.stderr.write(`Cannot listen on ${config.host}:${config.port}: ${errorOrigin(error)}\n`);
  await app.close();
  process.exit(1);
}
