import { createServer } from "node:http";

const server = createServer((req, res) => {
  if (req.url === "/health" && (req.method === "GET" || req.method === "HEAD")) {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end(req.method === "HEAD" ? undefined : "OK\n");
    return;
  }
  res.writeHead(404, { "content-type": "text/plain" });
  res.end("Not Found\n");
});

server.listen(8080, "0.0.0.0", () => {
  console.log("[upstream-stub] listening on 0.0.0.0:8080");
});

for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => {
    server.close(() => process.exit(0));
  });
}
