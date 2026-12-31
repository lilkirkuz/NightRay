const {
  app,
  BrowserWindow,
  ipcMain,
  safeStorage,
  dialog,
  clipboard,
  Menu,
} = require("electron");
const { randomUUID } = require("node:crypto"),
  path = require("node:path"),
  fs = require("node:fs"),
  net = require("node:net");
const { Engine, services, lookup, config } = require("./engine"),
  { parse, update } = require("./profiles");
const QR = require("qrcode"),
  jsQR = require("jsqr"),
  YAML = require("yaml");
app.setName("NightRay");
if (!app.requestSingleInstanceLock()) {
  app.quit();
  return;
}
const { SystemProxy } = require("./system");
const { Tunnel, egress } = require("./tunnel");

let system, tunnel;
let history = [];
const portable = require("./portable");
const subscription = require("./subscription");
let identify;
async function consent(raw, settings, old = {}) {
  const host = subscription.address(raw).host;
  if (
    (settings.hwid && !old.hwid) ||
    (settings.interval &&
      (settings.interval !== old.interval || settings.hwid !== old.hwid))
  ) {
    const r = await dialog.showMessageBox(win, {
      type: "question",
      message: "Разрешить запросы подписки к " + host + "?",
      detail:
        (settings.hwid
          ? "При добавлении и обновлениях отправляется случайный HWID этой установки. У одного провайдера он общий для разрешённых подписок. Это может занять место в лимите устройств. "
          : "Без HWID. ") +
        (settings.interval
          ? "Пока приложение запущено, обновлять каждые " +
            settings.interval +
            " ч."
          : "Только вручную при включённом HWID."),
      buttons: ["Отмена", "Разрешить"],
      defaultId: 0,
      cancelId: 0,
    });
    return r.response === 1;
  }
  return true;
}
const rules = require("./rules");
function labelFor(host) {
  if (typeof host !== "string") return "—";
  const domain = host.toLowerCase();
  for (const [service, domains] of Object.entries(services))
    if (
      domains.split(" ").some((d) => d === domain || domain.endsWith("." + d))
    )
      return service;
  return net.isIP(domain) ? "IP-адрес" : "Другой домен";
}
function backupPath() {
  return path.join(path.dirname(file), "previous.bin");
}
function backupState() {
  fs.writeFileSync(
    backupPath() + ".tmp",
    safeStorage.encryptString(JSON.stringify(state)),
    { mode: 0o600 },
  );
  fs.renameSync(backupPath() + ".tmp", backupPath());
}

const { Health } = require("./health");
const health = new Health();
async function shutdown() {
  health.reset();
  history = [];
  try {
    await tunnel.stop();
  } finally {
    core.egress = null;
    try {
      system.restore();
    } finally {
      await core.stop();
    }
  }
}
async function switchTunnel(s) {
  if (tunnel.active) {
    await shutdown();
    return {};
  }
  if (system.active) return { error: "Сначала отключите системный прокси." };
  const selected = group(s)?.nodes[s.index];
  if (!selected) return { error: "Сначала выберите сервер." };
  const previous = !!core.child;
  const route = await egress();
  if (previous) await core.stop();
  core.egress = route;
  try {
    await core.start(s);
    await tunnel.start(s.port, route.servers[0], s.ipv6 !== false);
    if (!core.child || !tunnel.active) throw Error();
    return {};
  } catch (error) {
    await shutdown();
    if (previous) await core.start(s);
    throw error;
  }
}
let state = {
    groups: [],
    enabled: { YouTube: true },
    custom: {},
    mode: "rules",
    other: false,
    port: 17890,
    ipv6: true,
    theme: "dark",
    index: 0,
  },
  win,
  core,
  file,
  busy = false;
const group = (s) => s.groups.find((g) => g.id === s.group);
let revision = 0;
const view = () => ({
  ...state,
  revision,
  syncBase: undefined,
  notice: health.notice,
  recovering: health.retryAt > 0,
  canRestore: fs.existsSync(backupPath()),
  services: { ...services, ...state.custom },
  system: system.active,
  tun: tunnel.active,
  active: !!core.child,
  groups: state.groups.map((g) => ({
    id: g.id,
    name: g.name,
    subscription: !!g.url,
    hwid: g.hwid === true,
    deviceLimit: g.deviceLimit === true,
    interval: g.interval || 0,
    hidden: !!g.hidden,
    problem: subscription.reasons[g.reason],
    failed: g.failed,
    quota: g.quota,
    updated: g.updated,
    issues: g.issues,
    skipped: g.skipped,
    nodes: g.nodes.map((p) => ({
      name: p.name,
      type: p.type,
      transport: p.flow || p.network || (p.tls ? "TLS" : ""),
    })),
  })),
});
function save(s) {
  if (!safeStorage.isEncryptionAvailable()) throw Error();
  fs.writeFileSync(
    file + ".tmp",
    safeStorage.encryptString(JSON.stringify({ ...s, record: false })),
    { mode: 0o600 },
  );
  fs.renameSync(file + ".tmp", file);
}
function probe(p) {
  return new Promise((resolve) => {
    const start = Date.now(),
      socket = net.connect(p.port, p.server);
    function done(value) {
      socket.destroy();
      resolve(value);
    }
    socket.setTimeout(5000, () => done("Тайм-аут"));
    socket.on("error", () => done("Недоступен"));
    socket.on("connect", () => done(Date.now() - start + " мс"));
  });
}
function domain(input) {
  const name = new URL("https://" + input.trim()).hostname;
  if (
    !/^[a-z0-9.-]+$/.test(name) ||
    name.includes("..") ||
    name.endsWith(".") ||
    name.startsWith(".") ||
    name === "constructor"
  )
    throw Error();
  return name;
}
async function run(action, a = {}) {
  const s = structuredClone(state),
    g = s.groups.find((x) => x.id === a.id),
    p = g?.nodes[a.i];
  let msg = "";
  if (
    health.retryAt &&
    ![
      "view",
      "connect",
      "reconnect",
      "stats",
      "option",
      "clearHistory",
    ].includes(action)
  )
    return { error: "Отмените повторное подключение на главной." };
  if (
    core.egress &&
    !tunnel.active &&
    !["view", "stats", "connect"].includes(action)
  )
    return { error: "Связь с TUN потеряна. Дождитесь отключения." };
  switch (action) {
    case "view":
      return {};
    case "tun":
      health.reset();
      return switchTunnel(s);
    case "system":
      health.reset();
      if (tunnel.active) return { error: "Сначала отключите TUN." };
      if (system.active) system.restore();
      else {
        const running = !!core.child;
        if (!running) await core.start(s);
        try {
          system.enable(s.port);
        } catch (error) {
          if (!running && !system.active) await core.stop();
          throw error;
        }
      }
      return {};
    case "reconnect": {
      if (system.active || tunnel.active || core.egress)
        return { error: "Сначала отключите системный режим." };
      health.reset();
      await core.stop();
      await core.start(s);
      return {};
    }
    case "connect":
      if (
        health.retryAt ||
        core.egress ||
        core.child ||
        system.active ||
        tunnel.active
      ) {
        await shutdown();
      } else {
        health.reset();
        await core.start(s);
      }
      return {};
    case "pathTest": {
      if (a.revision !== revision)
        return { error: "Список изменился. Откройте сервер заново." };
      if (!p || core.child || system.active || tunnel.active || tunnel.pending)
        return { error: "Выберите узел и отключите NightRay перед проверкой." };
      const controller = new AbortController();
      const task = require("./path-test").testPath(
        core.bin,
        g,
        a.i,
        s.ipv6,
        a,
        controller.signal,
      );
      pendingTest = { controller, task };
      try {
        return await task;
      } finally {
        pendingTest = null;
      }
    }
    case "test":
      if (!p && !group(s)) return { error: "Сначала добавьте сервер" };
      return { msg: await probe(p || group(s).nodes[s.index]) };
    case "scenario": {
      if (core.child || system.active || tunnel.active)
        return { error: "Перед применением сценария отключите NightRay." };
      const changes = require("./scenario").evaluate(a.input, s.enabled);
      if (!changes.length) return { msg: "Нет изменений" };
      const { response } = await dialog.showMessageBox(win, {
        type: "question",
        message: "Применить изменения и включить режим правил?",
        detail: changes
          .map(([k, v]) => k + " → " + (v ? "Прокси" : "Напрямую"))
          .join("\n"),
        buttons: ["Отмена", "Применить"],
        defaultId: 0,
        cancelId: 0,
      });
      if (response !== 1) return {};
      backupState();
      Object.assign(s.enabled, Object.fromEntries(changes));
      s.mode = "rules";
      msg = "Сценарий применён. Изменено сервисов · " + changes.length;
      break;
    }
    case "sync": {
      if (core.child || system.active || tunnel.active)
        return { error: "Отключите NightRay перед синхронизацией." };
      const r = await dialog.showOpenDialog(win, {
        properties: ["openDirectory"],
        title: "Выберите папку для зашифрованных настроек",
      });
      if (r.canceled) return {};
      const dir = r.filePaths[0],
        sync = require("./preferences");
      const plan = await sync.plan(dir, a.password, s);
      const differences = Object.keys(plan.local).filter(
        (k) => plan.local[k] !== plan.remote[k],
      );
      const conflict = plan.conflicts.length > 0;
      const label = (v) =>
        typeof v === "boolean"
          ? v
            ? "прокси"
            : "напрямую"
          : v === "light"
            ? "светлая"
            : "тёмная";
      const { response } = await dialog.showMessageBox(win, {
        type: "question",
        message: conflict
          ? "Различия без общей версии. Какие значения оставить?"
          : plan.head.rev
            ? "Синхронизировать настройки?"
            : "Записать тумблеры и тему в новую папку синхронизации?",
        detail:
          differences
            .map(
              (k) =>
                (k === "theme" ? "Тема" : k) +
                " · " +
                (plan.conflicts.includes(k)
                  ? "здесь " +
                    label(plan.local[k]) +
                    ", в папке " +
                    label(plan.remote[k])
                  : "применится " + label(plan.values[k])),
            )
            .join("\n") ||
          "Серверы, пользовательские домены и подписки не передаются.",
        buttons: conflict
          ? ["Отмена", "С этого устройства", "Из папки"]
          : ["Отмена", "Подтвердить"],
        defaultId: 0,
        cancelId: 0,
      });
      if (response !== 1 && !(conflict && response === 2)) return {};
      const changed = differences.some(
        (k) =>
          (plan.conflicts.includes(k) && response === 2) ||
          plan.values[k] !== plan.local[k],
      );
      const next = await sync.apply(
        dir,
        a.password,
        plan,
        s,
        response === 2 ? "remote" : "local",
      );
      if (changed) backupState();
      save(next);
      state = next;
      revision++;
      return {
        msg: "Настройки синхронизированы · версия " + next.syncBase.rev,
      };
    }
    case "moduleURL": {
      s.modules ??= [];
      if (s.modules.length >= 100) throw Error();
      const mod = await rules.fromURL(a.url);
      mod.name += " · " + (s.modules.length + 1);
      s.modules.push(mod);
      msg =
        "Загружено правил " +
        mod.list.length +
        " · пропущено " +
        mod.skipped +
        ". Модуль выключен.";
      break;
    }
    case "moduleAdd": {
      const mod = rules.moduleFrom(
        a.input,
        "Модуль " + ((s.modules?.length || 0) + 1),
      );
      s.modules ??= [];
      if (s.modules.length >= 100) throw Error();
      s.modules.push(mod);
      s.mode = "rules";
      msg = "Правил в модуле " + mod.list.length;
      break;
    }
    case "moduleSwitch":
    case "moduleRemove":
    case "moduleDown":
    case "moduleUp": {
      const i = s.modules.findIndex((m) => m.id === a.id);
      if (i < 0) throw Error();
      if (action === "moduleRemove") s.modules.splice(i, 1);
      else if (action === "moduleDown") {
        if (i + 1 < s.modules.length)
          [s.modules[i], s.modules[i + 1]] = [s.modules[i + 1], s.modules[i]];
      } else if (action === "moduleUp") {
        if (i > 0)
          [s.modules[i], s.modules[i - 1]] = [s.modules[i - 1], s.modules[i]];
      } else s.modules[i].enabled = !s.modules[i].enabled;
      break;
    }
    case "exportRules": {
      const { filePath } = await dialog.showSaveDialog(win, {
        defaultPath: "NightRay.conf",
      });
      if (filePath)
        fs.writeFileSync(
          filePath,
          "[Rule]\n" +
            rules.serialize(rules.ordered(s)) +
            "\nFINAL," +
            (s.other ? "PROXY" : "DIRECT") +
            "\n",
          { flag: "wx", mode: 0o600 },
        );
      return {};
    }
    case "backup": {
      const links = a.links === true;
      const { response } = await dialog.showMessageBox(win, {
        type: "warning",
        message: "Сохранить зашифрованные профили?",
        detail:
          "Копия содержит пароли и ключи серверов. " +
          (links
            ? "Включены секретные адреса подписок."
            : "Адреса подписок исключены.") +
          " Заголовки провайдера не переносятся.",
        buttons: ["Отмена", "Сохранить"],
        defaultId: 0,
        cancelId: 0,
      });
      if (response !== 1) return {};
      const payload = portable.forExport(s, links);
      const { filePath } = await dialog.showSaveDialog(win, {
        defaultPath: "NightRay-" + Date.now() + ".nray",
      });
      if (filePath)
        fs.writeFileSync(filePath, await portable.seal(payload, a.password), {
          flag: "wx",
          mode: 0o600,
        });
      return { msg: filePath ? "Зашифрованная копия сохранена" : "" };
    }
    case "restore":
    case "rollback": {
      if (health.retryAt)
        return { error: "Сначала отмените перезапуск на главной." };
      if (core.child || tunnel.active || system.active)
        return { error: "Перед восстановлением отключите NightRay." };
      let data;
      if (action === "restore") {
        const r = await dialog.showOpenDialog(win, {
          properties: ["openFile"],
          filters: [{ name: "NightRay", extensions: ["nray"] }],
        });
        if (r.canceled) return {};
        const f = r.filePaths[0];
        if (fs.statSync(f).size > 16777300) throw Error();
        data = await portable.open(fs.readFileSync(f), a.password);
      } else
        data = JSON.parse(
          safeStorage.decryptString(fs.readFileSync(backupPath())),
        );
      portable.validate(data);
      const prior = fs.existsSync(backupPath())
        ? fs.readFileSync(backupPath())
        : null;
      backupState();
      data.record = false;
      data.onOpen = false;
      for (const row of data.groups) {
        if (row.hwid || row.interval) {
          delete row.etag;
          delete row.reason;
        }
        delete row.hwid;
        delete row.interval;
        delete row.scheduled;
      }
      try {
        save(data);
      } catch (error) {
        if (prior) {
          fs.writeFileSync(backupPath() + ".tmp", prior, {
            mode: 0o600,
            flush: true,
          });
          fs.renameSync(backupPath() + ".tmp", backupPath());
        }
        throw error;
      }
      state = data;
      revision++;
      history = [];
      return { msg: "Профили и правила восстановлены. Подключение выключено." };
    }
    case "rules": {
      const r = require("./rules").parseRules(a.input);
      s.imported = r.list;
      if (r.other !== undefined) s.other = r.other;
      s.mode = "rules";
      msg = "Импортировано " + r.list.length + " · Пропущено " + r.skipped;
      break;
    }
    case "clearRules":
      s.imported = [];
      break;
    case "lookup":
      return {
        msg: {
          DIRECT: "Напрямую",
          NightRay: "Через прокси",
          REJECT: "Блокировать",
        }[lookup(s, net.isIP(a.host) ? a.host : domain(a.host))],
      };
    case "clearHistory":
      history = [];
      return {};
    case "stats": {
      history = history.filter((x) => Date.now() - x.seen < 900000);
      if (!core.child) return { stats: null, history };
      const d = await core.api("/connections");
      if (s.record) {
        const ids = new Set(history.map((x) => x.id));
        for (const c of d.connections || [])
          if (!ids.has(c.id))
            history.unshift({
              id: c.id,
              host: labelFor(c.metadata.host || c.metadata.destinationIP),
              ip: "",
              seen: Date.now(),
              network: c.metadata.network,
              via: c.chains.join(" → "),
              start: c.start,
            });
        history = history.slice(0, 200);
      }

      return {
        history,
        stats: {
          up: d.uploadTotal,
          down: d.downloadTotal,
          since: core.since,
          items: (d.connections || [])
            .slice(0, 100)
            .map((c) => [
              labelFor(c.metadata.host || c.metadata.destinationIP),
              c.chains.join(" → "),
            ]),
        },
      };
    }
    case "disconnectAll":
      await core.api("/connections", "DELETE");
      return {};
    case "choose":
      if (!p) throw Error();
      s.index = a.i;
      s.group = g.id;
      break;
    case "option":
      if (
        ![
          "other",
          "ipv6",
          "port",
          "mode",
          "theme",
          "record",
          "onOpen",
          "reconnectLocal",
        ].includes(a.key)
      )
        throw Error();
      if (a.key === "ipv6" && tunnel.active)
        return { error: "Перед изменением IPv6 отключите TUN." };
      if (a.key === "port" && (system.active || tunnel.active))
        return { error: "Сначала отключите системный прокси." };
      if (
        a.key === "port" &&
        (!Number.isInteger(a.value) || a.value < 1024 || a.value > 65535)
      )
        throw Error();
      if (a.key === "record" && !a.value) history = [];
      if (a.key === "reconnectLocal" && !a.value) health.reset();
      s[a.key] = a.value;
      break;
    case "switch":
      s.enabled[a.name] = !s.enabled[a.name];
      s.mode = "rules";
      break;
    case "custom": {
      const d = domain(a.host);
      if (
        Object.values({ ...services, ...s.custom }).some((x) =>
          x.split(" ").includes(d),
        )
      )
        throw Error();
      s.custom[d] = d;
      s.enabled[d] = true;
      s.mode = "rules";
      break;
    }
    case "uncustom":
      delete s.custom[a.name];
      delete s.enabled[a.name];
      break;
    case "paste":
      return { input: clipboard.readText().trim() };
    case "qr": {
      const img = clipboard.readImage(),
        size = img.getSize();
      if (!size.width || size.width * size.height > 10000000) throw Error();
      const b = img.toBitmap({ scaleFactor: 1 });
      for (let i = 0; i < b.length; i += 4) {
        const v = b[i];
        b[i] = b[i + 2];
        b[i + 2] = v;
      }
      const result = jsQR(new Uint8ClampedArray(b), size.width, size.height);
      if (!result) throw Error();
      return { input: result.data };
    }
    case "details":
      return { input: YAML.stringify({ proxies: [p] }) };
    case "edit": {
      if (!p) throw Error();
      const data = parse(a.input);
      if (data.nodes.length !== 1 || data.skipped) throw Error();
      g.nodes[a.i] = data.nodes[0];
      break;
    }
    case "showQR":
      return {
        image: await QR.toDataURL(YAML.stringify({ proxies: [p] }), {
          width: 350,
        }),
      };
    case "file": {
      const r = await dialog.showOpenDialog(win, { properties: ["openFile"] });
      if (r.canceled) return {};
      const f = r.filePaths[0];
      if (fs.statSync(f).size > 4194304) throw Error();
      return { input: fs.readFileSync(f, "utf8") };
    }
    case "export": {
      const { filePath } = await dialog.showSaveDialog(win, {
        defaultPath: "NightRay.yaml",
      });
      if (filePath)
        fs.writeFileSync(
          filePath,
          YAML.stringify({ proxies: s.groups.flatMap((g) => g.nodes) }),
          { mode: 0o600, flag: "wx" },
        );
      return {};
    }
    case "subInfo": {
      if (!g?.url) throw Error();
      return {
        settings: {
          filter: g.filter || "",
          exclude: g.exclude || "",
          limit: g.hidden ? "0" : +g.limit > 0 ? g.limit : "",
          interval: g.interval || 0,
          hwid: g.hwid === true,
        },
      };
    }
    case "subOptions": {
      if (!g?.url) throw Error();
      const settings = subscription.options(a);
      if (!(await consent(g.url, settings, g))) return { cancelled: true };
      Object.assign(g, settings, {
        etag: undefined,
        reason: undefined,
        scheduled: Date.now(),
      });
      msg = "Сохранено. Фильтры применятся при обновлении.";
      break;
    }
    case "groupMove": {
      if (!g || ![-1, 1].includes(a.direction)) throw Error();
      const n = s.groups.indexOf(g),
        next = n + a.direction;
      if (s.groups[next]) [s.groups[n], s.groups[next]] = [s.groups[next], g];
      break;
    }
    case "add": {
      const settings = a.url ? subscription.options(a) : {};
      if (a.url && !(await consent(a.url, settings)))
        return { cancelled: true };
      const data = a.url
        ? await update(
            {
              url: a.url,
              agent: settings.hwid ? undefined : a.agent,
              ...settings,
              udp: a.udp,
              tfo: a.tfo,
            },
            undefined,
            identify,
          )
        : parse(a.input);
      const obj = {
        ...data,
        id: randomUUID(),
        name:
          a.name?.trim() ||
          (a.url ? "Подписка " : "Серверы ") + (s.groups.length + 1),
      };
      s.groups.push(obj);
      if (!s.group) {
        s.group = obj.id;
        s.index = 0;
      }
      msg = "Добавлено " + obj.nodes.length + " · Пропущено " + obj.skipped;
      break;
    }
    case "refresh": {
      const r = await require("./profiles").refreshGroups(
        s,
        a.id,
        !!core.child,
        undefined,
        identify,
        a.kind,
      );
      msg =
        r.done + r.failed === 0
          ? "Подписок нет"
          : "Обновлено " +
            r.done +
            (r.failed ? " · Сохранены прежние данные для " + r.failed : "");
      if (g?.reason) msg = subscription.reasons[g.reason];
      break;
    }
    case "duplicate":
      s.groups.push({ id: randomUUID(), name: "Копия", nodes: [p] });
      break;
    case "delete":
      if (p) {
        g.nodes.splice(a.i, 1);
        if (s.group === g.id && a.i < s.index) s.index--;
      }
      if (!p || !g.nodes.length) s.groups = s.groups.filter((x) => x !== g);
      if (s.group === g.id && (!p || a.i === state.index)) {
        await shutdown();
        s.group = s.groups[0]?.id;
        s.index = 0;
      }
      break;
    default:
      throw Error();
  }
  const restart =
    core.child && JSON.stringify(config(state)) !== JSON.stringify(config(s));
  if (
    ["refresh", "rules", "moduleRemove", "clearRules", "delete"].includes(
      action,
    )
  )
    backupState();
  try {
    if (restart) {
      await core.stop();
      await core.start(s);
    }
    save(s);
    state = s;
    revision++;
  } catch (e) {
    if (restart) {
      await core.stop();
      await core.start(state);
    }
    throw e;
  }
  return { msg };
}
app.whenReady().then(async () => {
  const dir = app.getPath("userData");
  file = path.join(dir, "profiles.bin");
  identify = subscription.vault(dir, safeStorage);
  const base = app.isPackaged
    ? process.resourcesPath
    : path.join(__dirname, "build");
  tunnel = new Tunnel(base);
  system = new SystemProxy(dir, base);
  system.codec = safeStorage;
  if (system.active) {
    try {
      system.restore();
    } catch {
      system.failed = true;
      dialog.showErrorBox(
        "NightRay",
        "Не удалось вернуть прежний прокси. Проверьте сетевые настройки ОС.",
      );
    }
  }
  try {
    if (fs.existsSync(file))
      state = JSON.parse(safeStorage.decryptString(fs.readFileSync(file)));
  } catch {
    dialog.showErrorBox(
      "NightRay",
      "Не удалось расшифровать профили. Данные сохранены без изменений.",
    );
    app.quit();
    return;
  }
  core = new Engine(
    path.join(base, process.platform === "win32" ? "mihomo.exe" : "mihomo"),
    dir,
  );
  state.record = false;
  core.onCrash = () => {
    history = [];
    if (quitting) return;
    health.crash(state.reconnectLocal && !core.egress && !system.active);
    if (core.egress) tunnel.stop().catch(() => {});
  };
  Menu.setApplicationMenu(
    Menu.buildFromTemplate([
      ...(process.platform === "darwin" ? [{ role: "appMenu" }] : []),
      { role: "editMenu" },
      { role: "windowMenu" },
    ]),
  );
  setInterval(async () => {
    history = history.filter((x) => Date.now() - x.seen < 900000);
    if (quitting || busy) return;
    busy = true;
    try {
      if (
        core.egress &&
        (!core.child || !tunnel.active || health.lost(core.egress))
      ) {
        try {
          await shutdown();
        } finally {
          health.notice =
            "TUN остановлен. Проверьте сеть и подключитесь заново.";
        }
      } else if (
        core.child &&
        !system.active &&
        !core.egress &&
        state.reconnectLocal &&
        health.returned()
      ) {
        await core.stop();
        try {
          await core.start(state);
          health.notice = "Сеть снова доступна. Локальный прокси перезапущен.";
        } catch {
          health.crash(true);
        }
      } else if (!core.child && system.active && !system.failed) {
        try {
          system.restore();
          health.notice = "Прокси остановлен. Настройки ОС восстановлены.";
        } catch {
          system.failed = true;
          health.notice =
            "Не удалось вернуть настройки ОС. Проверьте системный прокси.";
          dialog.showErrorBox("NightRay", health.notice);
        }
      } else if (
        !core.child &&
        !system.active &&
        !core.egress &&
        health.retryAt &&
        Date.now() >= health.retryAt
      ) {
        health.retryAt = 0;
        try {
          await core.start(state);
          health.notice = "Локальный прокси перезапущен.";
        } catch {
          health.crash(state.reconnectLocal);
        }
      }
    } catch {
      health.notice =
        "Отключение не подтверждено. Проверьте сетевые настройки ОС.";
    } finally {
      busy = false;
    }
  }, 1500);
  win = new BrowserWindow({
    width: 1024,
    height: 768,
    minWidth: 480,
    minHeight: 520,
    backgroundColor: "#000000",
    autoHideMenuBar: true,
    titleBarStyle: process.platform === "darwin" ? "hidden" : "default",
    icon: path.join(__dirname, "logo.png"),
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      sandbox: true,
      spellcheck: false,
    },
  });
  win.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  win.webContents.on("will-navigate", (e) => e.preventDefault());
  require("./updates").register(require("electron"), win);
  ipcMain.handle("request", async (e, action, args) => {
    if (quitting || e.senderFrame !== win.webContents.mainFrame || busy)
      return { error: "Дождитесь завершения операции" };
    busy = true;
    try {
      return { ...(await run(action, args)), state: view() };
    } catch (error) {
      if (
        error instanceof subscription.ProviderError ||
        error instanceof require("./xhttp").Unsupported
      )
        return { state: view(), error: error.message };
      return {
        state: view(),
        error:
          {
            subOptions:
              "Проверьте фильтры, максимум от 0 до 5000 и интервал от 1 до 24 ч.",
            moduleURL:
              "Проверьте HTTPS-адрес. Переходы запрещены, нужны поддерживаемые правила.",
            scenario: "Проверьте команды и названия сервисов. До 64 строк.",
            sync: "Синхронизация не завершена. Проверьте пароль, права и целостность версий в папке.",
            rollback:
              "Не удалось проверить сохранённую версию. Текущие профили не заменены.",
            backup:
              "Файл не создан. Выберите новое имя и пароль от 12 символов.",
            restore:
              "Не удалось открыть копию. Проверьте пароль и формат файла.",
            tun: "Не удалось включить или подтвердить отключение TUN. Проверьте права, наличие другого VPN и физический интерфейс с IPv4 DNS.",
            system:
              "Не удалось изменить системный прокси. Проверьте текущий прокси, PAC и разрешения ОС.",
            connect: "Не удалось запустить прокси. Проверьте сервер и порт.",
            add: "Проверьте формат, адрес HTTPS или фильтр. Поддерживаемых узлов не найдено.",
            refresh: "Обновление не удалось. Старый список сохранён.",
            qr: "Скопируйте изображение QR-кода.",
            export: "Выберите новое имя файла.",
          }[action] || "Операция не выполнена. Проверьте параметры.",
      };
    } finally {
      busy = false;
    }
  });
  setInterval(async () => {
    if (
      quitting ||
      busy ||
      core.child ||
      tunnel.active ||
      system.active ||
      health.retryAt ||
      !state.groups.some((g) => subscription.due(g))
    )
      return;
    busy = true;
    try {
      await run("refresh", { kind: "scheduled" });
      if (!win.isDestroyed()) win.webContents.send("subscription-update");
    } catch {
    } finally {
      busy = false;
    }
  }, 60000);
  await win.loadFile(path.join(__dirname, "index.html"));
});
let quitting = false,
  pendingTest;
app.on("before-quit", (event) => {
  if (pendingTest) {
    event.preventDefault();
    if (!quitting) {
      quitting = true;
      pendingTest.controller.abort();
      pendingTest.task.then(
        () => app.quit(),
        () => app.quit(),
      );
    }
    return;
  }
  if (core && (tunnel?.active || tunnel?.pending || core.child) && !quitting) {
    event.preventDefault();
    if (!quitting) {
      quitting = true;
      shutdown()
        .catch(() =>
          dialog.showErrorBox(
            "NightRay",
            "Отключение не подтверждено. Проверьте сеть и системный прокси.",
          ),
        )
        .finally(() => app.quit());
    }
    return;
  }
  try {
    system?.restore();
  } catch {
    dialog.showErrorBox(
      "NightRay",
      "Проверьте системный прокси. Резервная копия сохранена.",
    );
  }
  core?.child?.kill();
});
app.on("window-all-closed", () => app.quit());
