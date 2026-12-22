const express = require("express");
const os = require("os");

const app = express();
const port = Number(process.env.PORT || 8080);

function getRuntimeUser() {
  try {
    const info = os.userInfo();
    if (info && info.username) {
      return info.username;
    }
    if (info && typeof info.uid === "number") {
      return `uid:${info.uid}`;
    }
  } catch {
    // Hardened/minimal containers without an /etc/passwd entry can throw ENOENT.
  }
  return process.env.USER || "unknown";
}

app.get("/health", (_req, res) => {
  res.status(200).json({ status: "ok", user: getRuntimeUser() });
});

app.get("/items", (_req, res) => {
  res.status(200).json({ items: ["sbom-check", "cve-triage", "skill-loop"] });
});

app.listen(port, "0.0.0.0", () => {
  console.log(`Server listening on http://0.0.0.0:${port}`);
});