class Health {
  constructor() {
    this.reset();
  }
  reset() {
    this.retryAt = 0;
    this.notice = "";
    this.attempts = [];
    this.offline = false;
  }
  crash(retry, now = Date.now()) {
    this.retryAt = 0;
    this.attempts = this.attempts.filter((t) => now - t < 60000);
    if (!retry || this.attempts.length >= 3) {
      this.notice = "Ядро остановлено. Проверьте соединение и настройки.";
      return;
    }
    this.retryAt = now + 2000 * 2 ** this.attempts.length;
    this.attempts.push(now);
    this.notice =
      "Сбой ядра. Попытка перезапуска " + this.attempts.length + " из 3.";
  }
  returned(interfaces = require("node:os").networkInterfaces()) {
    const available = Object.values(interfaces).some((items) =>
      items?.some(
        (i) =>
          !i.internal &&
          i.family === "IPv4" &&
          !i.address.startsWith("169.254."),
      ),
    );
    const was = this.offline;
    this.offline = !available;
    return was && available;
  }
  lost(route, interfaces = require("node:os").networkInterfaces()) {
    return (
      !!route.ip && !interfaces[route.name]?.some((i) => i.address === route.ip)
    );
  }
}
module.exports = { Health };
