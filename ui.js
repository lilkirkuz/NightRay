const $ = (s) => document.querySelector(s);
const paths = [
  "M2 11 12 2l10 9M5 9v12h5v-7h4v7h5V9",
  "M2 19V5q0-2 2-2h5l3 3h8q2 0 2 2v2H6L2 21h17l3-11",
  "M1 12h6l2 5 3-14 3 18 2-9h6",
  "M9 4l1-2h4l1 2 2 1 3-.2 2 4-2 2v2l2 2-2 4-3-.2-2 1-1 2h-4l-1-2-2-1-3 .2-2-4 2-2v-2L2 9l2-4 3 .2zM16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0",
  "M12 3v18M3 12h18",
  "M15 3l-9 9 9 9",
  "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM15 14v3h6v4h-3M14 21h1M20 14h1",
  "M21 10a9 9 0 1 0 0 5M21 4v6h-6",
  "M12 2a10 10 0 1 0 .01 0M12 11v6M12 7v.3",
  "M3 6h18M6 12h12M9 18h6",
  "M4 12l5 5L20 6",
  "M9 5H5v17h14V5h-4M9 3h6v4H9zM9 12h6M9 16h5",
];
const icon = (i) =>
  `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${paths[i]}"/></svg>`;
const esc = (x) =>
  String(x ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
const names = [
  "Главная",
  "Настройка",
  "Данные",
  "Настройки",
  "Добавить сервер",
  "Маршрутизация",
  "Подробнее",
  "Правило тестирования",
  "Тип",
  "О программе",
  "Локальные правила",
];
const modes = { rules: "Настройка", proxy: "Прокси", direct: "Напрямую" };
let state,
  page = 0,
  fold = new Set(),
  order = false,
  selected,
  stats,
  records = [],
  toast,
  loading = false,
  draft = {},
  kind = "Subscribe",
  search = "";
const types = [
  "Shadowsocks",
  "ShadowsocksR",
  "Subscribe",
  "VMess",
  "VLESS",
  "Relay",
  "Socks5",
  "Socks5 Over TLS",
  "HTTP",
  "HTTPS",
  "HTTP2",
  "HTTP3",
  "Trojan",
  "Hysteria",
  "Hysteria2",
  "AnyTLS",
  "TUIC",
  "Juicity",
  "SSH",
  "WireGuard",
  "Snell",
  "Brook",
  "Lua",
  "Список / YAML",
];
const schemes = [
  "ss",
  "ssr",
  "",
  "vmess",
  "vless",
  "relay",
  "socks5",
  "socks5s",
  "http",
  "https",
  "http2",
  "http3",
  "trojan",
  "hysteria",
  "hysteria2",
  "anytls",
  "tuic",
  "juicity",
  "ssh",
  "wg",
  "snell",
  "brook",
];
const btn = (action, content, title = "", cls = "") =>
  `<button class="${cls}" data-a="${esc(action)}" title="${esc(title)}">${content}</button>`;
const row = (label, right = "", action = "") =>
  action
    ? btn(action, `<span class="grow">${label}</span>${right}`, "", "row")
    : `<div class="row"><span class="grow">${label}</span>${right}</div>`;
const link = (label, a, sub = "") =>
  row(label, `<span class="muted">${sub}</span><i>›</i>`, a);
const sw = (label, a, on, desc = "") =>
  `<label class="row"><span class="grow">${label}${desc ? "<small>" + desc + "</small>" : ""}</span><input type="checkbox" data-s="${esc(a)}" ${on ? "checked" : ""}></label>`;
const field = (label, name, placeholder = "", value = "", type = "text") =>
  `<label class="row">${label}<input type="${type}" id="${name}" autocomplete="off" placeholder="${esc(placeholder)}" value="${esc(value)}"></label>`;
const section = (inner, h = "", hint = "") =>
  `${h ? "<h3>" + h + "</h3>" : ""}<section>${inner}</section>${hint ? "<p>" + hint + "</p>" : ""}`;
const action = (label, a) => btn(a, label, "", "row action");
const msg = (t) => {
  clearTimeout(toast);
  $("output").textContent = t;
  toast = setTimeout(() => ($("output").textContent = ""), 4200);
};
const current = () =>
  state.groups.find((g) => g.id === state.group)?.nodes[state.index];
const back = () =>
  page === 8 ? 4 : [7, 10].includes(page) ? 1 : page === 9 ? 3 : 0;
function quotaLabel(q) {
  if (!q) return "";
  const gb = (n) => (n / 1073741824).toFixed(1) + " ГБ";
  const s = [];
  if (q.total)
    s.push(gb((q.upload || 0) + (q.download || 0)) + " из " + gb(q.total));
  if (q.expire && q.expire < 10000000000)
    s.push("до " + new Date(1000 * q.expire).toLocaleDateString());
  return s.length ? " · " + s.join(" · ") : "";
}
let release = { status: "checking" };
function releasePanel() {
  const labels = {
    checking: "Проверяем GitHub…",
    current: "Установлена последняя версия",
    error: "Проверка или загрузка не удалась",
    busy: "Дождитесь завершения",
    saving: "Загружаем и проверяем файл…",
    saved: "SHA-256 совпадает. Откройте установщик в папке загрузок.",
    available:
      "Доступна версия " +
      release.version +
      (release.preview ? " · предварительная" : ""),
  };
  return section(
    row(
      '<span id="releaseState" role="status">' +
        labels[release.status] +
        "</span>",
    ) +
      (release.status === "available"
        ? action("Скачать установщик", "releaseDownload")
        : "") +
      (["checking", "saving"].includes(release.status)
        ? ""
        : action("Проверить обновления", "releaseCheck")),
    "GitHub Releases",
    "При запуске проверяем доступные версии, включая предварительные. Установщик запускаете вы. Перед установкой отключите NightRay и сохраните резервную копию.",
  );
}
async function checkRelease(download = false) {
  if (release.status === "saving") return;
  release = { status: download ? "saving" : "checking" };
  if (page === 9) render();
  try {
    release = await window.releaseRequest(download ? "download" : "check");
  } catch {
    release = { status: "error" };
  }
  if (page === 9 || (page === 0 && release.status === "available")) render();
  if (download && page !== 9)
    msg(
      release.status === "saved"
        ? "Файл проверен и сохранён"
        : "Загрузка не удалась",
    );
}
function home() {
  const node = current();
  const bar =
    sw(
      state.active
        ? esc(node?.name)
        : state.recovering
          ? "Повторное подключение"
          : "Не подключено",
      "connect",
      state.active || state.recovering,
      state.active
        ? state.tun
          ? "Системный туннель · TUN"
          : state.system
            ? "Системный прокси"
            : "Локальный прокси · 127.0.0.1:" + state.port
        : "",
    ) +
    link("Маршрутизация", "p5", modes[state.mode]) +
    link("Проверить через узел", "pathCurrent", "URL") +
    row("Проверить порт", '<span class="blue">TCP</span>', "test");
  const tools = `<span class="grow">Группа прокси</span>${btn("paste", icon(11), "Вставить")}${btn("refresh", icon(7), "Обновить подписки")}${btn("sort", icon(9), "Сортировать")}`;
  return (
    (release.status === "available"
      ? section(link("Доступна версия " + release.version, "p9", "Обновить"))
      : "") +
    section(
      bar +
        ((state.active || state.notice) && !state.system && !state.tun && node
          ? action("Переподключить локальный прокси", "reconnect")
          : ""),
      "",
      state.notice
        ? esc(state.notice)
        : state.tun
          ? "TUN активен. Выключение остановит туннель и локальное подключение."
          : state.system
            ? "Системный прокси активен."
            : "Для приложений с прокси HTTP или SOCKS5 на 127.0.0.1:" +
              state.port,
    ) +
    section(
      state.groups
        .map((g) => {
          const hide = g.hidden || fold.has(g.id);
          const entries = g.nodes.map((p, i) => ({ ...p, i }));
          if (order) entries.sort((a, b) => a.name.localeCompare(b.name));
          return (
            `<div class="row">${btn("fold:" + g.id, `<i>${hide ? "›" : "⌄"}</i><span>${esc(g.name)}<small>${g.hwid ? "HWID · " : g.deviceLimit ? "Лимит устройств · " : ""}${g.hidden ? "Скрыто · " : ""}${g.interval ? g.interval + " ч · " : ""}${g.problem ? esc(g.problem) + " · " : g.failed ? "Обновление не удалось · " : ""}${g.nodes.length} серверов${quotaLabel(g.quota)}${g.updated ? " · " + new Date(g.updated).toLocaleString() : ""}${g.skipped ? " · пропущено " + g.skipped : ""}${g.issues?.length ? " · " + esc(g.issues.join(" · ")) : ""}</small></span>`, "", "grow")}${g.subscription ? btn("subInfo:" + g.id, "•••", "Параметры подписки") + btn("refresh:" + g.id, icon(7), "Обновить") : ""}${btn("remove:" + g.id, "Удалить")}</div>` +
            (hide
              ? ""
              : entries
                  .map((p) => {
                    const id = g.id + ":" + p.i;
                    return `<div class="row">${btn("choose:" + id, `${state.group === g.id && state.index === p.i ? '<span class="dot"></span>' : ""}<span>${esc(p.name)}<small>${esc([p.type, p.transport].filter(Boolean).join(" / ").toUpperCase())}</small></span>`, "", "grow")}${btn("info:" + id, icon(8), "Подробнее")}</div>`;
                  })
                  .join(""))
          );
        })
        .join("") + action("＋ Добавить сервер", "p4"),
      tools,
      state.groups.length
        ? "Нажмите на группу, чтобы свернуть серверы. Точка отмечает выбранный сервер."
        : "Добавьте подписку по ссылке или импортируйте сервер из файла, текста или QR-кода.",
    )
  );
}
function rules() {
  const list = Object.keys(state.services)
    .map(
      (n, i) =>
        `<div class="row service"><span class="badge c${i}">${["▶", "♪", "➤", "D", "◎", "S", "N", "✳", "♪", "T", "GH", "VK"][i] || "↗"}</span><span class="grow">${esc(n)}</span>${state.custom[n] ? btn("uncustom:" + n, "Удалить") : ""}<small>${state.enabled[n] ? "Прокси" : "Напрямую"}</small><input aria-label="${esc(n)}" type="checkbox" data-s="switch:${esc(n)}" ${state.enabled[n] ? "checked" : ""}></div>`,
    )
    .join("");
  return (
    section(
      link("Маршрутизация", "p5", modes[state.mode]) +
        link("Правило тестирования", "p7") +
        link("Локальные правила", "p10", String(state.imported?.length || 0)),
    ) +
    `<input class="search" placeholder="Поиск сервисов" id="search" value="${esc(search)}">` +
    section(
      list,
      "Сервисы",
      state.mode === "rules"
        ? "Включено — через прокси, выключено — напрямую. Изменения перезапускают активный прокси."
        : "Сейчас действует общий режим. Изменение тумблера включит правила сервисов.",
    ) +
    section(
      sw("Остальной трафик через прокси", "other", state.other) +
        field("Домен", "domain", "example.org") +
        action("Добавить домен", "custom"),
    )
  );
}
function subscriptionFields(d) {
  return (
    sw(
      "HWID устройства",
      "hwid",
      d.hwid,
      "Случайный ID для этого провайдера. Только с подтверждением. Используется User Agent NightRay.",
    ) +
    field("Фильтр", "filter", "Часть названия", d.filter) +
    field("Исключить", "exclude", "Часть названия", d.exclude) +
    field("Максимум", "limit", "0 — скрыть, пусто — все", d.limit, "number") +
    row(
      "Обновление",
      '<select id="interval" aria-label="Интервал обновления">' +
        Array.from(
          { length: 25 },
          (_, i) =>
            '<option value="' +
            i +
            '" ' +
            (i === Number(d.interval || 0) ? "selected" : "") +
            ">" +
            (i ? i + " ч" : "Без расписания") +
            "</option>",
        ).join("") +
        "</select>",
    )
  );
}
function form() {
  const subscription = kind === "Subscribe";
  const manual = [
    "HTTP",
    "HTTPS",
    "Socks5",
    "Socks5 Over TLS",
    "HTTP2",
    "HTTP3",
    "SSH",
    "Relay",
    "Shadowsocks",
    "VLESS",
    "Trojan",
    "AnyTLS",
    "Hysteria2",
    "Snell",
    "TUIC",
  ].includes(kind);
  const input = subscription
    ? field("URL", "url", "https://…", draft.url, "password") +
      subscriptionFields(draft) +
      field("User Agent", "agent", "NightRay/0.8.0", draft.agent) +
      sw("UDP-переадресация", "udp", draft.udp ?? true) +
      sw("Быстрое открытие TCP", "tfo", draft.tfo)
    : `<div class="row"><textarea autocomplete="off" spellcheck="false" id="input" placeholder="${schemes[types.indexOf(kind)] ? schemes[types.indexOf(kind)] + "://…" : "Ссылки, Base64, Clash YAML или WireGuard"}">${esc(draft.input)}</textarea></div>`;
  return (
    section(
      link("Тип", "p8", kind) +
        input +
        field("Примечания", "name", "Название группы", draft.name),
      "",
      subscription
        ? "Используйте прямой HTTPS URL подписки или YAML-файла Clash. По расписанию обновляется только при запущенном приложении и отключённом подключении."
        : "Вставьте готовую ссылку или список.",
    ) +
    (manual
      ? section(
          field("Адрес", "server", "example.org") +
            field("Порт", "port", "443", "", "number") +
            field(
              kind === "Shadowsocks" ? "Метод" : "Логин / UUID",
              "user",
              kind === "Shadowsocks" ? "aes-256-gcm" : "",
            ) +
            field("Пароль", "pass", "", "", "password") +
            field("Параметры", "extra", "sni=…&security=tls"),
          "Или заполните вручную",
        )
      : "") +
    section(
      action("Вставить из буфера", "paste") +
        action("QR-код из буфера", "qr") +
        action("Импортировать файл", "file"),
    )
  );
}
function data() {
  const bytes = (n) => (n / 1048576).toFixed(2) + " МБ";
  return (
    section(
      row("Отправлено", bytes(stats?.up || 0)) +
        row("Получено", bytes(stats?.down || 0)) +
        row("Подключения", stats?.items.length || 0) +
        action("Обновить", "p2"),
      "Статистика",
      stats ? "С начала текущего сеанса прокси" : "Прокси выключен",
    ) +
    section(
      action("Синхронизировать через папку", "sync"),
      "Тумблеры и тема",
      "Только встроенные сервисы и тема. Папку и пароль выбираете при каждом запуске синхронизации. Перед записью можно отменить изменения.",
    ) +
    section(action("Экспортировать серверы", "export"), "Серверы") +
    section(
      action("Сохранить зашифрованную копию", "backup") +
        action("Загрузить копию", "restore") +
        (state.canRestore
          ? action("Вернуться к предыдущей версии", "rollback")
          : ""),
      "Полная резервная копия",
      "Для переноса всех профилей сохраните файл и откройте его на другом устройстве. В копии есть серверы и правила. Адреса подписок добавляются по выбору. Пароль не сохраняется.",
    ) +
    section(
      sw("Запоминать подключения", "record", state.record) +
        (state.record
          ? action("Очистить журнал", "clearHistory") +
            records
              .map((r) =>
                row(
                  esc(r.host) +
                    "<small>" +
                    esc(
                      [r.network, r.ip, new Date(r.start).toLocaleTimeString()]
                        .filter(Boolean)
                        .join(" · "),
                    ) +
                    "</small>",
                  esc(r.via),
                ),
              )
              .join("")
          : ""),
      "Журнал",
      "Только название сервиса, без адресов. До 200 записей в памяти на 15 минут. Снимки активных соединений собираются на этой вкладке каждые 4 секунды. Отключение стирает журнал.",
    ) +
    (stats
      ? section(
          stats.items
            .map(([host, route]) => row(esc(host), esc(route)))
            .join("") + action("Закрыть соединения", "disconnectAll"),
          "Активные соединения",
        )
      : "")
  );
}
function render() {
  document.body.classList.toggle("light", state.theme === "light");
  $("aside").innerHTML =
    "<nav>" +
    names
      .slice(0, 4)
      .map((n, i) =>
        btn(
          "p" + i,
          icon(i) + n,
          "",
          i === ([7, 9, 10].includes(page) ? back() : page < 4 ? page : 0)
            ? "on"
            : "",
        ),
      )
      .join("") +
    "</nav>";
  $("header").innerHTML =
    (page >= 4
      ? btn("p" + back(), icon(5), "Назад")
      : page === 0
        ? btn("qr", icon(6), "QR-код из буфера")
        : "<span></span>") +
    "<b>" +
    (page ? names[page] : '<img src="logo.png" alt="">NightRay') +
    "</b>" +
    (page === 0
      ? btn("p4", icon(4), "Добавить")
      : page === 4
        ? btn("save", "Сохранить", "", "blue")
        : "<span></span>");
  const p = state.groups.find((g) => g.id === selected?.id)?.nodes[selected?.i];
  $("article").innerHTML = [
    home,
    rules,
    data,
    () =>
      section(
        sw(
          "Перезапуск локального прокси",
          "reconnectLocal",
          state.reconnectLocal,
          "После возврата IPv4 или сбоя ядра. До трёх повторов при сбое. Без TUN и системного прокси.",
        ) +
          sw("Системный прокси", "system", state.system) +
          sw(
            "Системный туннель (TUN)",
            "tun",
            state.tun,
            "Экспериментально · требуются права администратора",
          ),
        "Подключение",
        "Прокси действует для приложений с поддержкой настроек ОС. TUN меняет маршруты устройства и перехватывает DNS. Режимы взаимоисключающие.",
      ) +
      section(
        field("Порт HTTP / SOCKS5", "port", "", state.port, "number") +
          action("Применить порт", "port") +
          sw("IPv6", "ipv6", state.ipv6),
        "Локальный прокси",
        "Только 127.0.0.1. Перед сменой порта отключите системный режим.",
      ) +
      section(
        sw(
          "Обновлять подписки при запуске",
          "onOpen",
          state.onOpen,
          "Подписки с HWID пропускаются. Для них доступно отдельное расписание.",
        ) +
          state.groups
            .filter((g) => g.subscription)
            .map((g) =>
              link(
                esc(g.name),
                "subInfo:" + g.id,
                (g.hwid
                  ? "HWID · "
                  : g.deviceLimit
                    ? "Лимит устройств · "
                    : "") + (g.interval ? g.interval + " ч" : "Без расписания"),
              ),
            )
            .join(""),
        "Подписки",
      ) +
      section(
        sw("Светлая тема", "theme", state.theme === "light") +
          link("О программе и обновления", "p9"),
        "Оформление",
      ),
    form,
    () =>
      section(
        Object.entries(modes)
          .map(([k, v]) =>
            row(v, state.mode === k ? icon(10) : "", "mode:" + k),
          )
          .join(""),
        "Маршрутизация",
        "Настройка применяет правила сервисов. В остальных режимах весь трафик локального прокси идёт выбранным путём.",
      ) + section(link("Сервисы", "p1")),
    () =>
      section(
        row("Название", esc(p?.name)) +
          row("Тип", esc(p?.type)) +
          row("Транспорт", esc(p?.transport || "—")) +
          action("Проверить через узел", "pathSelected") +
          action("Проверить порт TCP", "probe") +
          action("Редактировать", "edit") +
          action("Дублировать", "duplicate") +
          action("Показать QR-код", "showQR") +
          action("Удалить сервер", "delete"),
      ),
    () =>
      section(
        field("Домен или IP", "host", "music.yandex.ru") +
          action("Проверить маршрут", "lookup"),
        "",
        "Без DNS-запроса. Для проверки IP-подсети введите адрес IPv4 или IPv6.",
      ),
    () =>
      section(
        types
          .map((v, i) =>
            v === "Lua"
              ? row(v, "<small>Скрипты отключены</small>")
              : row(
                  v +
                    (i === 2
                      ? "<small>URL подписки или URL YAML-файла Clash</small>"
                      : ["VLESS", "VMess", "Trojan"].includes(v)
                        ? "<small>TCP, WS, gRPC, XHTTP</small>"
                        : ""),
                  v === kind ? icon(10) : "",
                  "type:" + i,
                ),
          )
          .join(""),
        "Выбрать тип",
      ),
    () =>
      '<img class="brand" src="logo.png" alt="NightRay">' +
      section(
        row("NightRay", "0.8.0") +
          row("Mihomo", "1.19.36") +
          row("Лицензия", "GPL-3.0"),
        "",
        "Независимый клиент. Данные профилей защищены системным хранилищем ключей.",
      ) +
      releasePanel(),
    () =>
      section(
        action("Сценарий сервисов", "scenario") +
          action("Добавить модуль правил", "moduleAdd") +
          action("Загрузить модуль по HTTPS", "moduleURL") +
          (state.modules || [])
            .map(
              (m, i) =>
                '<div class="row">' +
                sw(
                  esc(m.name),
                  "moduleSwitch:" + m.id,
                  m.enabled,
                  m.list.length + " правил",
                ) +
                (i ? btn("moduleUp:" + m.id, "↑", "Выше") : "") +
                (i + 1 < state.modules.length
                  ? btn("moduleDown:" + m.id, "↓", "Ниже")
                  : "") +
                btn("moduleView:" + m.id, "Список") +
                btn("moduleRemove:" + m.id, "Удалить") +
                "</div>",
            )
            .join(""),
        "Модули",
        "После сервисов действуют модули сверху вниз, затем локальные правила. Загружается только секция Rule. Скрипты и FINAL модулей не применяются.",
      ) +
      section(
        action("Импортировать .conf или список", "rules") +
          (state.imported?.length || state.modules?.some((m) => m.enabled)
            ? action("Экспортировать модули и локальные правила", "exportRules")
            : "") +
          (state.imported?.length
            ? action("Удалить импортированные правила", "clearRules")
            : ""),
        "Локальные файлы",
        "Приоритет у тумблеров сервисов и пользовательских доменов. Затем действуют правила файла в исходном порядке. FINAL меняет маршрут остального трафика.",
      ) +
      section(
        (state.imported || [])
          .slice(0, 300)
          .map(([type, dest, via]) =>
            row(esc(dest) + "<small>" + type + "</small>", via),
          )
          .join(""),
        "Первые 300 правил",
      ),
  ][page]();
  filterList();
}
function filterList() {
  document
    .querySelectorAll(".service")
    .forEach(
      (el) =>
        (el.style.display = el.textContent
          .toLowerCase()
          .includes(search.toLowerCase())
          ? ""
          : "none"),
    );
}
document.oninput = (e) => {
  if (e.target.id === "search") {
    search = e.target.value;
    filterList();
  }
};
function collect(scope = "article") {
  return Object.fromEntries(
    [...$(scope).querySelectorAll("input,textarea,select")].map((el) => [
      el.id || el.dataset.s,
      el.type === "checkbox" ? el.checked : el.value.trim(),
    ]),
  );
}
async function call(a, args) {
  loading = true;
  document.body.classList.add("busy");
  try {
    const r = await window.request(a, args);
    if (r.state) state = r.state;
    if (r.msg || r.error) msg(r.msg || r.error);
    return r;
  } finally {
    loading = false;
    document.body.classList.remove("busy");
  }
}
async function go(n) {
  if (n !== 2) {
    records = [];
    stats = null;
  }
  if (n === 2) {
    const result = await call("stats");
    stats = result.stats;
    records = result.history || [];
  }
  if (n !== 4 && n !== 8) draft = {};
  if (n === 4 && page !== 8) {
    kind = "Subscribe";
    draft = {};
  }
  page = n;
  render();
  if (n === 4 && $("#agent")) $("#agent").disabled = !!draft.hwid;
  $("article").scrollTop = 0;
}
async function handle(value, on) {
  if (loading) return;
  const [a, id, i] = value.split(":"),
    args = { id, i: i === undefined ? undefined : +i };
  if (/^p\d+$/.test(a)) {
    if (page === 4) draft = collect();
    return go(+a.slice(1));
  }
  if (a === "releaseCheck" || a === "releaseDownload")
    return checkRelease(a === "releaseDownload");
  if (a === "type") {
    kind = types[id];
    return go(4);
  }
  if (a === "pathCurrent" || a === "pathSelected") {
    const ref =
      a === "pathCurrent" ? { id: state.group, i: state.index } : selected;
    const node = state.groups.find((g) => g.id === ref.id)?.nodes[ref.i];
    if (!node) return msg("Сначала выберите сервер");
    if (state.active) return msg("Перед проверкой отключите NightRay");
    $("dialog").innerHTML =
      "<h3>Проверить через узел</h3><p>" +
      esc(node.name) +
      " · " +
      esc(node.type.toUpperCase()) +
      "</p>" +
      field("URL", "probeUrl", "https://example.org/") +
      field("Таймаут, с", "probeTime", "1–15", "5", "number") +
      '<label class="row">Ожидаемый код<select id="probeCode"><option value="2xx">Любой 2xx</option><option>200</option><option>204</option></select></label>' +
      '<p>Один HEAD через этот сервер без переходов. Укажите свой HTTPS-адрес без параметров. Адрес не сохраняется.</p><p id="probeResult" role="status"></p>' +
      action("Запустить", "pathRun:" + ref.id + ":" + ref.i) +
      action("Закрыть", "close");
    $("#probeResult").dataset.revision = state.revision;
    $("dialog").showModal();
    return;
  }
  if (a === "pathRun") {
    const output = $("#probeResult");
    output.textContent = "Проверяем…";
    const r = await call("pathTest", {
      ...args,
      revision: +output.dataset.revision,
      url: $("#probeUrl").value.trim(),
      timeout: $("#probeTime").value,
      expected: $("#probeCode").value,
    });
    output.textContent = r.error || r.msg;
    return;
  }
  if (a === "info") {
    selected = args;
    return go(6);
  }
  if (a === "subInfo") {
    const { settings } = await call(a, args);
    if (!settings) return;
    const pos = state.groups.findIndex((g) => g.id === id);
    $("dialog").innerHTML =
      "<h3>Параметры подписки</h3>" +
      subscriptionFields(settings) +
      "<p>Фильтры применяются при следующем обновлении. Расписание действует только пока NightRay открыт и отключён.</p>" +
      (pos > 0 ? action("Переместить выше", "groupMove:" + id + ":0") : "") +
      (pos + 1 < state.groups.length
        ? action("Переместить ниже", "groupMove:" + id + ":1")
        : "") +
      action("Сохранить", "subOptions:" + id) +
      action("Отмена", "close");
    $("dialog").showModal();
    return;
  }
  if (a === "subOptions" || a === "groupMove") {
    const data =
      a === "subOptions"
        ? collect("dialog")
        : { direction: i === "0" ? -1 : 1 };
    const r = await call(a, { ...data, id });
    if (r.cancelled) return;
    if (r.error) {
      alert(r.error);
      return;
    }
    $("dialog").close();
    render();
    return;
  }
  if (a === "sort") order = !order;
  else if (a === "fold") {
    if (fold.has(id)) fold.delete(id);
    else fold.add(id);
  } else if (["paste", "file", "qr"].includes(a)) {
    const { input } = await call(a);
    if (!input) return;
    const sub =
      input.startsWith("sub://") ||
      (/^https:\/\/[^\s]+$/i.test(input) && !new URL(input).username);
    draft = sub ? { url: input } : { input };
    kind = sub ? "Subscribe" : "Список / YAML";
    page = 4;
  } else if (a === "save") {
    draft = collect();
    if (kind !== "Subscribe" && !draft.input && draft.server) {
      const auth = [draft.user, draft.pass].map(encodeURIComponent);
      if (!auth[1]) auth.pop();
      draft.input =
        schemes[types.indexOf(kind)] +
        "://" +
        (auth.join(":") ? auth.join(":") + "@" : "") +
        draft.server +
        ":" +
        draft.port +
        "?" +
        draft.extra +
        "#" +
        encodeURIComponent(draft.name || kind);
    }
    const r = await call(
      "add",
      kind === "Subscribe" ? draft : { input: draft.input, name: draft.name },
    );
    if (r.error || r.cancelled) return;
    draft = {};
    return go(0);
  } else if (
    a === "tun" &&
    on &&
    !confirm(
      "Включить TUN? Это изменит системные маршруты и DNS до отключения. Отключите другие VPN перед запуском. ОС запросит права администратора.",
    )
  )
    return render();
  else if (
    a === "system" &&
    on &&
    !confirm(
      "Включить системный HTTP/HTTPS-прокси для приложений на этом компьютере?",
    )
  )
    return render();
  else if (a === "connect" && !current()) return go(4);
  else if (
    [
      "mode",
      "port",
      "theme",
      "ipv6",
      "other",
      "record",
      "onOpen",
      "reconnectLocal",
    ].includes(a)
  ) {
    await call("option", {
      key: a,
      value:
        a === "mode"
          ? id
          : a === "port"
            ? +$("#port").value
            : a === "theme"
              ? on
                ? "light"
                : "dark"
              : on,
    });
    if (a === "mode") return go(0);
  } else if (["switch", "uncustom"].includes(a)) await call(a, { name: id });
  else if (a === "custom") await call(a, { host: $("#domain").value });
  else if (a === "lookup") return call(a, { host: $("#host").value });
  else if (a === "moduleURL") {
    $("dialog").innerHTML =
      "<h3>Модуль по HTTPS</h3><p>Разовая загрузка без перенаправлений. Адрес не сохраняется. Новый модуль выключен.</p>" +
      field("Адрес", "ruleurl", "https://", "", "password") +
      action("Загрузить", "fetchRules") +
      action("Отмена", "close");
    $("dialog").showModal();
    return;
  } else if (a === "fetchRules") {
    const url = $("#ruleurl").value.trim();
    $("dialog").close();
    await call("moduleURL", { url });
  } else if (a === "moduleAdd") {
    const { input } = await call("file");
    if (!input) return;
    await call("moduleAdd", { input });
  } else if (a === "moduleView") {
    const mod = state.modules.find((m) => m.id === id);
    $("dialog").innerHTML =
      "<h3>" +
      esc(mod.name) +
      "</h3><textarea readonly></textarea>" +
      action("Закрыть", "close");
    $("dialog textarea").value = mod.list.map((r) => r.join(",")).join("\n");
    $("dialog").showModal();
    return;
  } else if (a === "moduleRemove") {
    if (
      confirm("Удалить модуль и его правила? Будет сохранена копия для отката.")
    )
      await call(a, args);
  } else if (a === "scenario") {
    $("dialog").innerHTML =
      '<h3>Сценарий сервисов</h3><p>До 64 строк. Команды выполняются по порядку один раз после подтверждения. Пример</p><textarea id="scenarioText" maxlength="4096" spellcheck="false">SET "YouTube" ON&#10;IF "YouTube" ON THEN SET "Яндекс Музыка" OFF</textarea>' +
      action("Посмотреть изменения", "scenarioRun") +
      action("Отмена", "close");
    $("dialog").showModal();
    return;
  } else if (a === "scenarioRun") {
    const input = $("#scenarioText").value;
    const r = await call("scenario", { input });
    if (r.error) {
      alert(r.error);
      return;
    }
    $("dialog").close();
    return go(1);
  } else if (a === "backup" || a === "restore" || a === "sync") {
    if (
      a === "restore" &&
      !confirm(
        "После выбора и проверки копии профили и правила будут заменены. Текущее состояние сохранится для отката. Продолжить?",
      )
    )
      return;
    $("dialog").innerHTML =
      "<h3>" +
      (a === "sync"
        ? "Синхронизация настроек"
        : a === "backup"
          ? "Создать копию"
          : "Загрузить копию") +
      "</h3>" +
      field("Пароль", "pass1", "От 12 символов", "", "password") +
      (a !== "restore" ? field("Повторите", "pass2", "", "", "password") : "") +
      (a === "backup"
        ? sw(
            "Включить адреса подписок",
            "backupLinks",
            false,
            "Могут содержать ключи доступа",
          )
        : "") +
      action(a === "sync" ? "Выбрать папку" : "Выбрать файл", "portable:" + a) +
      action("Отмена", "close");
    $("dialog").showModal();
    $("#pass1").focus();
    return;
  } else if (a === "portable") {
    const password = $("#pass1").value;
    if (
      password.length < 12 ||
      ($("#pass2") && password !== $("#pass2").value)
    ) {
      alert(
        "Пароль должен содержать минимум 12 символов. Проверьте совпадение полей.",
      );
      return;
    }
    const links = $('[data-s="backupLinks"]')?.checked === true;
    $("dialog").close();
    const r = await call(id, { password, links });
    records = [];
    stats = null;
    if (!r.error) return go(2);
  } else if (a === "rollback") {
    if (
      !confirm(
        "Восстановить предыдущие профили и правила? Текущее состояние сохранится для обратного переключения.",
      )
    )
      return;
    await call(a);
    return go(2);
  } else if (a === "rules") {
    const { input } = await call("file");
    if (
      !input ||
      !confirm(
        "Заменить ранее импортированные правила и применить FINAL из файла?",
      )
    )
      return;
    await call("rules", { input });
  } else if (a === "clearRules") {
    if (
      confirm(
        "Удалить импортированные правила? Настройки сервисов и маршрут остального трафика сохранятся.",
      )
    )
      await call(a);
  } else if (a === "export") {
    if (
      confirm(
        "Экспорт содержит пароли и ключи в открытом виде. Сохранить новый файл?",
      )
    )
      await call(a);
    return;
  } else if (a === "edit") {
    if (!confirm("Показать параметры сервера, включая пароль и ключи?")) return;
    const r = await call("details", selected);
    if (!r.input) return;
    $("dialog").innerHTML =
      '<h3>Редактировать сервер</h3><p>Обновление подписки заменит локальные изменения.</p><div class="row"><textarea id="editNode" spellcheck="false"></textarea></div>' +
      action("Сохранить", "applyEdit") +
      action("Отмена", "close");
    $("#editNode").value = r.input;
    $("dialog").showModal();
    return;
  } else if (a === "applyEdit") {
    const result = await call("edit", {
      ...selected,
      input: $("#editNode").value,
    });
    if (result.error) {
      alert(result.error);
      return;
    }
    $("dialog").close();
    render();
    return;
  } else if (a === "showQR") {
    if (!confirm("QR-код содержит ключи сервера. Показать?")) return;
    const { image } = await call(a, selected);
    if (image) {
      $("dialog").innerHTML =
        '<img src="' + image + '" alt="QR">' + action("Закрыть", "close");
      $("dialog").showModal();
    }
    return;
  } else if (a === "close") {
    $("dialog").close();
    $("dialog").innerHTML = "";
    return;
  } else if (a === "clearHistory") {
    await call(a);
    records = [];
    render();
    return;
  } else if (a === "disconnectAll") {
    await call(a);
    return go(2);
  } else if (["delete", "remove", "duplicate", "probe"].includes(a)) {
    if (
      ["delete", "remove"].includes(a) &&
      !confirm(
        a === "delete"
          ? "Удалить сервер из NightRay?"
          : "Удалить группу вместе со всеми её серверами из NightRay?",
      )
    )
      return;
    await call(
      a === "remove" ? "delete" : a === "probe" ? "test" : a,
      a === "remove" ? args : selected,
    );
    if (a !== "probe") return go(0);
  } else await call(a, args);
  render();
}
$("dialog").onclose = () => {
  $("dialog").innerHTML = "";
};
document.onclick = (e) => {
  const b = e.target.closest("button");
  if (b) handle(b.dataset.a).catch(() => msg("Проверьте введённые данные"));
};
document.onchange = (e) => {
  if (e.target.dataset.s === "hwid" && page === 4 && $("#agent"))
    $("#agent").disabled = e.target.checked;
  if (e.target.dataset.s && !e.target.closest("dialog") && page !== 4)
    handle(e.target.dataset.s, e.target.checked);
};
call("view").then(async () => {
  render();
  checkRelease();
  if (state?.onOpen && state.groups.some((g) => g.subscription)) {
    await call("refresh", { kind: "open" });
    render();
  }
});
setInterval(async () => {
  if (
    !loading &&
    (state?.active || state?.recovering || state?.system || state?.tun) &&
    [0, 2, 3].includes(page)
  ) {
    const hadTunnel = state.tun,
      hadNotice = state.notice,
      wasActive = state.active;
    const r = await call(page === 2 ? "stats" : "view");
    stats = r.stats;
    records = r.history || [];
    if (
      page === 2 ||
      state.active !== wasActive ||
      state.notice !== hadNotice ||
      hadTunnel !== state.tun
    )
      render();
  }
}, 4000);

window.onSubscriptionUpdate(() => {
  if (!loading && [0, 3].includes(page) && !$("dialog").open)
    call("view").then(render);
});
