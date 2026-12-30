const http = require("node:http"),
  tls = require("node:tls"),
  fs = require("node:fs"),
  os = require("node:os"),
  path = require("node:path"),
  net = require("node:net");
const { Engine, free } = require("./engine");

function target(raw, server) {
  if (
    typeof raw !== "string" ||
    raw.length > 1024 ||
    !/^https?:\/\/[^/?#@\\]+(?:\/[^?#\\]*)?$/.test(raw) ||
    /[\x00-\x20\x7f]/.test(raw)
  )
    throw Error();
  const u = new URL(raw);
  if (
    u.hostname === "127.0.0.1" &&
    server === "127.0.0.1" &&
    /^https?:\/\/127\.0\.0\.1(?:[:/]|$)/.test(raw)
  )
    return u;
  if (
    u.protocol !== "https:" ||
    net.isIP(u.hostname) ||
    !/^(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z]{2,63}$/.test(u.hostname) ||
    /\.(localhost|local|internal|lan|home|arpa|onion)$/.test(u.hostname)
  )
    throw Error();
  return u;
}
// The HTTP parser can only use the established tunnel. No DNS or direct retry.
function measure(port, u, ms, signal) {
  return new Promise((resolve) => {
    const start = performance.now(),
      secure = u.protocol === "https:";
    const authority = u.hostname + ":" + (u.port || (secure ? 443 : 80));
    let socket,
      request,
      connect,
      finished = false;
    const abort = () => finish({ error: "Проверка отменена" });
    const timer = setTimeout(
      () => finish({ error: "Истекло время ожидания" }),
      ms,
    );
    function finish(result) {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      signal.removeEventListener("abort", abort);
      request?.destroy();
      socket?.destroy();
      connect?.destroy();
      resolve(result);
    }
    const fail = () =>
      finish({ error: "Нет ответа через узел. Проверьте узел, адрес и TLS." });
    if (signal.aborted) return abort();
    signal.addEventListener("abort", abort, { once: true });
    connect = http.request({
      host: "127.0.0.1",
      port,
      method: "CONNECT",
      path: authority,
      headers: { Host: authority },
      agent: false,
      maxHeaderSize: 16384,
    });
    connect
      .on("error", fail)
      .once("connect", (response, stream, head) => {
        if (finished) {
          stream.destroy();
          return;
        }
        socket = stream;
        socket.on("error", fail);
        if (response.statusCode !== 200 || head.length) return fail();
        function send() {
          if (finished) return;
          const agent = new http.Agent({ keepAlive: false });
          agent.createConnection = () => socket;
          request = http.request(
            {
              method: "HEAD",
              host: u.hostname,
              path: u.pathname,
              headers: { Host: u.host, Connection: "close" },
              agent,
              maxHeaderSize: 16384,
            },
            (res) => {
              finish({
                status: res.statusCode,
                ms: Math.round(performance.now() - start),
              });
              res.destroy();
            },
          );
          request.on("error", fail).end();
        }
        if (!secure) return send();
        socket = tls.connect(
          {
            socket: stream,
            servername: net.isIP(u.hostname) ? undefined : u.hostname,
            host: u.hostname,
            rejectUnauthorized: true,
            ALPNProtocols: ["http/1.1"],
          },
          send,
        );
        socket.on("error", fail);
      })
      .end();
  });
}
async function testPath(bin, g, i, ipv6, { url, timeout, expected }, signal) {
  const node = g?.nodes[i];
  if (
    !Number.isInteger(i) ||
    !node ||
    !["2xx", "200", "204"].includes(expected) ||
    !Number.isInteger(+timeout) ||
    timeout < 1 ||
    timeout > 15
  )
    return { error: "Выберите узел, код и таймаут от 1 до 15 с." };
  let u;
  try {
    u = target(url, node.server);
  } catch {
    return {
      error:
        "Нужен HTTPS-адрес без логина, параметров и фрагмента. HTTP доступен только на локальном стенде.",
    };
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nr-path-"));
  const engine = new Engine(bin, dir);
  try {
    const port = await free();
    await engine.start({
      groups: [{ id: g.id, nodes: [node], udp: g.udp, tfo: g.tfo }],
      group: g.id,
      index: 0,
      port,
      ipv6,
      mode: "proxy",
      enabled: {},
    });
    const result = await measure(port, u, timeout * 1000, signal);
    if (result.error) return result;
    const { status, ms } = result;
    const ok =
      expected === "2xx" ? status >= 200 && status < 300 : status === +expected;
    return {
      msg:
        (ok ? "Доступен" : "Неожиданный ответ") +
        " · HTTP " +
        status +
        " · " +
        ms +
        " мс" +
        (status >= 300 && status < 400 ? " · переход запрещён" : ""),
    };
  } catch {
    return { error: "Не удалось запустить проверку через узел." };
  } finally {
    await engine.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
module.exports = { target, testPath, measure };
