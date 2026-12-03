import { api } from "../api.js";
import { h, spinner } from "../dom.js";

const PAGE_SIZE = 20;

export function renderHistoryPage(container) {
  let offset = 0;
  showHistory();

  async function showHistory(errorMessage = null) {
    container.replaceChildren(
      h("div", { class: "page history-page" },
        h("h1", { class: "page-title" }, "Lịch sử Query"),
        errorMessage
          ? h("div", { class: "error-box", role: "alert" },
            errorMessage,
            h("button", {
              class: "btn secondary",
              onclick: () => showHistory(),
            }, "Thử lại"))
          : h("div", { class: "waiting", role: "status" }, spinner(), " Đang tải lịch sử…")),
    );
    if (errorMessage) return;

    try {
      const page = await api.queryHistory(PAGE_SIZE, offset);
      renderRunList(page);
    } catch (error) {
      showHistory(error.message || "Không thể tải lịch sử Query.");
    }
  }

  function renderRunList(page) {
    const start = page.total ? page.offset + 1 : 0;
    const end = Math.min(page.offset + page.items.length, page.total);
    const cards = page.items.map((run) =>
      h("button", {
        class: "history-card",
        type: "button",
        onclick: () => showRun(run.run_id),
      },
      statusBadge(run.status),
      h("span", { class: "history-when", title: formatTimestamp(run.started_at) },
        relativeTime(run.started_at)),
      h("span", {}, formatDuration(run.duration_ms), ` · ${run.event_count} event`),
      h("span", {}, run.error_category ? `Mã lỗi: ${run.error_category}` : "—"),
      h("span", { class: "history-run-id muted small" }, run.run_id)),
    );
    const controls = h("div", { class: "pager" },
      h("button", {
        class: "btn secondary",
        type: "button",
        disabled: page.offset <= 0,
        onclick: () => { offset = Math.max(0, offset - PAGE_SIZE); showHistory(); },
      }, "Trước"),
      h("span", { class: "muted small" }, `${start}–${end} / ${page.total}`),
      h("button", {
        class: "btn secondary",
        type: "button",
        disabled: page.offset + page.items.length >= page.total,
        onclick: () => { offset += PAGE_SIZE; showHistory(); },
      }, "Sau"),
    );
    container.replaceChildren(h("div", { class: "page history-page" },
      h("h1", { class: "page-title" }, "Lịch sử Query"),
      page.items.length
        ? h("div", { class: "history-list" }, cards)
        : h("p", { class: "muted", role: "status" }, "Chưa có lịch sử Query."),
      controls,
    ));
  }

  async function showRun(runId) {
    container.replaceChildren(h("div", { class: "page history-page" },
      h("button", {
        class: "btn secondary",
        type: "button",
        onclick: () => showHistory(),
      }, "Quay lại danh sách"),
      h("h1", { class: "page-title" }, "Chi tiết lần chạy"),
      h("div", { class: "waiting", role: "status" }, spinner(), " Đang tải events…"),
    ));
    try {
      const detail = await api.queryRunEvents(runId);
      const rows = detail.events.map((event) =>
        h("tr", {},
          h("td", {}, event.event_type),
          h("td", {}, formatTimestamp(event.timestamp)),
          h("td", {}, event.status || "—"),
          h("td", {}, formatDuration(event.duration_ms)),
          h("td", {}, event.error_category || "—")),
      );
      container.replaceChildren(h("div", { class: "page history-page" },
        h("button", {
          class: "btn secondary",
          type: "button",
          onclick: () => showHistory(),
        }, "Quay lại danh sách"),
        h("h1", { class: "page-title" }, "Chi tiết lần chạy"),
        h("p", { class: "muted small history-run-id" }, detail.run_id),
        h("div", { class: "table-wrap" },
          h("table", {},
            h("thead", {}, h("tr", {},
              h("th", {}, "Event"),
              h("th", {}, "Thời điểm"),
              h("th", {}, "Trạng thái"),
              h("th", {}, "Thời lượng"),
              h("th", {}, "Mã lỗi"))),
            h("tbody", {}, rows))),
      ));
    } catch (error) {
      container.replaceChildren(h("div", { class: "page history-page" },
        h("button", {
          class: "btn secondary",
          type: "button",
          onclick: () => showHistory(),
        }, "Quay lại danh sách"),
        h("div", { class: "error-box", role: "alert" },
          error.message || "Không thể tải chi tiết lần chạy."),
      ));
    }
  }
}

function formatTimestamp(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? String(value) : date.toLocaleString();
}

function formatDuration(value) {
  return value === null || value === undefined ? "—" : `${Math.round(value)} ms`;
}

const RUN_STATUS = {
  succeeded: ["full", "Thành công"],
  refused: ["refused", "Bị từ chối"],
  failed: ["failed", "Lỗi"],
  timed_out: ["failed", "Quá thời gian"],
  budget_exhausted: ["partial", "Hết budget"],
};

function statusBadge(status) {
  const [tone, label] = RUN_STATUS[status] || ["", status || "Chưa kết thúc"];
  return h("span", { class: `badge history-status ${tone}` }, label);
}

const RELATIVE = new Intl.RelativeTimeFormat("vi", { numeric: "auto" });

/** "5 phút trước"; quá 1 ngày thì hiện ngày giờ đầy đủ. */
function relativeTime(value) {
  const date = new Date(value);
  if (!value || Number.isNaN(date.valueOf())) return "—";
  const seconds = Math.round((date.valueOf() - Date.now()) / 1000);
  if (Math.abs(seconds) < 60) return RELATIVE.format(seconds, "second");
  if (Math.abs(seconds) < 3600) return RELATIVE.format(Math.round(seconds / 60), "minute");
  if (Math.abs(seconds) < 86400) return RELATIVE.format(Math.round(seconds / 3600), "hour");
  return date.toLocaleString("vi-VN");
}
