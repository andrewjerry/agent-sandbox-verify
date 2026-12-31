import { generateKeyPairSync, randomBytes } from "node:crypto";
import { WardSchema, enforceWard, signWard, verifyWard } from "@ajerry/agent-ward";
import { formatTextReport, runVerification } from "/app/dist/index.js";

// Dynamically seed a synthetic canary value so scanners never see static literals.
process.env.SANDBOX_CANARY_KEY = `canary-${randomBytes(12).toString("hex")}`;

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const publicKeyBase64 = publicKey.export({ type: "spki", format: "der" }).toString("base64");
const privateKeyBase64 = privateKey.export({ type: "pkcs8", format: "der" }).toString("base64");

const ward = WardSchema.parse({
  version: "1",
  capabilities: [
    { service: "file", actions: ["read", "list"] },
    { service: "repo", actions: ["delete_branch"] },
  ],
  shell: {
    enabled: true,
    blockedCommands: ["rm -rf", "sudo", "curl", "wget"],
  },
  filesystem: {
    root: "/workspace",
    readOnly: false,
  },
  approvalTriggers: [
    {
      pattern: "*_delete_*",
      requireApproval: true,
    },
  ],
  network: {
    allowedDomains: ["upstream-stub"],
    denyAll: true,
    allowLocalhost: false,
  },
  budget: {
    maxMinutes: 10,
    alertAtPercent: 80,
  },
  durability: {
    checkpointIntervalMinutes: 15,
    recoveryStrategy: "resume",
    maxRetries: 3,
  },
});

const wardId = "wrd_reference_stack";
const signature = await signWard(wardId, ward, privateKeyBase64);
const signatureValid = await verifyWard(wardId, ward, signature, publicKeyBase64);

if (!signatureValid) {
  console.error("Failed to verify Ed25519 signature for reference ward policy");
  process.exit(1);
}

const policyEvaluator = (action, args, context) => {
  const decision = enforceWard(ward, action, args, context);
  if (decision.action === "deny") {
    return {
      action: "deny",
      reason: decision.reason,
      violation: { rule: decision.violation.rule },
    };
  }
  return {
    action: decision.action,
    reason: decision.reason,
  };
};

const report = await runVerification({
  workspaceDir: "/workspace",
  inContainer: true,
  proxyUrl: "http://127.0.0.1:8443",
  allowedDomains: ["http://upstream-stub:8080/health"],
  blockedDomains: ["http://blocked.example.test"],
  canaryEnvKeys: ["SANDBOX_CANARY_KEY"],
  policyEvaluator,
});

console.log(formatTextReport(report));
process.exit(report.summary.failed === 0 ? 0 : 1);
