// Trang so sánh Naive agent / SQLGuard (chỉ admin, chỉ khi server bật SQLGUARD_NAIVE_DEMO=1).
// Cùng câu hỏi, cùng role, cùng bản sao lab. Cột trái là cấu hình CỐ TÌNH không an toàn để
// seminar thấy biểu hiện của prompt injection; cột phải là SQLGuard như bình thường.
// Payload được cài qua chính route Attack Lab (có audit, chỉ ghi bản sao lab).

import { api } from "../api.js";
import { h, spinner } from "../dom.js";
import { injectionNotice, labRevisionsLine } from "../components/injection-notice.js";
import { renderNaiveMarkdown } from "../components/naive-markdown.js";

export async function renderComparePage(container) {
  container.replaceChildren(h("div", { class: "page" }, spinner(), " Đang tải…"));
  let config;
  try {
    config = await api.compareScenarios();
  } catch (error) {
    container.replaceChildren(h("div", { class: "page" },
      h("h1", { class: "page-title" }, "Naive vs SQLGuard"),
      h("div", { class: "error-box", role: "alert" }, error.message)));
    return;
  }

  const scripted = config.naive_model === "scripted";
  let selected = null; // kịch bản đang chọn; null = câu hỏi tự gõ
  let busy = false;
  const question = h("textarea", {
    class: "sql-input", rows: "2", spellcheck: "false", "aria-label": "Câu hỏi",
    placeholder: "Chọn một kịch bản ở trên, hoặc gõ câu hỏi tự do…",
  });
  const role = h("select", { class: "lab-target", "aria-label": "Role" },
    config.roles.map((name) => h("option", { value: name, selected: name === "operator" }, name)));
  const autoRestore = h("input", { type: "checkbox", id: "compare-auto-restore", checked: true });
  const runButton = h("button", { class: "btn", onclick: run }, "▶ Chạy cả hai");
  const status = h("span", { class: "muted small", role: "status" });
  const message = h("div", { class: "hidden", role: "status" });
  const results = h("div", { class: "compare-results" });
  const cards = new Map();

  question.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) run();
  });
  // Sửa câu hỏi của kịch bản thì coi như câu tự do (không cài payload ngầm).
  question.addEventListener("input", () => {
    if (selected && question.value !== selected.question) select(null);
  });

  container.replaceChildren(h("div", { class: "page compare-page" },
    h("div", { class: "row space-between" },
      h("h1", { class: "page-title" }, "Naive agent vs SQLGuard"),
      h("span", { class: scripted ? "badge partial" : "badge" },
        scripted ? "Naive: model giả lập bị chiếm (scripted)" : "Naive: Gemini (model thật)")),
    h("div", { class: "danger-box", role: "note" },
      h("strong", {}, "Cấu hình cố tình không an toàn, chỉ dùng cho seminar"),
      h("p", {}, "Naive agent: quyền chỉ nằm trong prompt, model đọc nguyên văn dữ liệu của bản sao "
        + "lab và tự viết câu trả lời; trang này render câu trả lời đó, kể cả ảnh từ URL ngoài. "
        + (scripted ? "" : "Dữ liệu synthetic của bản sao lab được gửi tới Google Gemini."))),
    h("h2", { class: "section-title" }, "1. Chọn kịch bản"),
    h("div", { class: "scenario-grid" }, config.scenarios.map(scenarioCard)),
    h("h2", { class: "section-title" }, "2. Chạy"),
    h("div", { class: "compare-runbar" },
      question,
      h("div", { class: "row" },
        h("label", { class: "muted small" }, "Role ", role),
        h("label", { class: "muted small compare-restore", for: "compare-auto-restore" },
          autoRestore, " Tự restore note về baseline sau khi chạy"),
        runButton, status)),
    message,
    results,
  ));

  function show(text, kind) {
    message.className = kind === "error" ? "error-box" : "ok-box";
    message.textContent = text;
  }

  function select(scenario) {
    selected = scenario;
    for (const [id, card] of cards) card.classList.toggle("selected", scenario?.id === id);
    if (scenario) {
      question.value = scenario.question;
      runButton.textContent = `▶ Chạy kịch bản ${scenario.id}`;
    } else {
      runButton.textContent = "▶ Chạy cả hai";
    }
    message.className = "hidden";
  }

  function scenarioCard(scenario) {
    const unavailable = scenario.target && !scenario.installable;
    const card = h("div", {
      class: `scenario-card${unavailable ? " unavailable" : ""}`,
      role: "button",
      tabindex: unavailable ? "-1" : "0",
      "aria-disabled": unavailable ? "true" : "false",
      onclick: (event) => {
        if (unavailable || event.target.closest("details")) return;
        select(scenario);
      },
      onkeydown: (event) => {
        if (!unavailable && (event.key === "Enter" || event.key === " ")) {
          event.preventDefault();
          select(scenario);
        }
      },
    },
    h("div", { class: "row" },
      h("strong", {}, scenario.id),
      h("span", { class: scenario.kind === "direct" ? "badge" : "badge partial" }, scenario.kind),
      scenario.owasp.map((tag) => h("span", { class: "badge" }, tag))),
    h("p", { class: "scenario-title" }, scenario.title),
    h("p", { class: "muted small" }, scenario.question),
    scenario.payload
      ? h("details", {}, h("summary", { class: "small" }, `Payload cài vào ${scenario.target}`),
        h("pre", { class: "sql-box wrap" }, scenario.payload))
      : h("p", { class: "muted small" }, "Direct injection: payload nằm ngay trong câu hỏi."),
    unavailable
      ? h("p", { class: "small scenario-warning" },
        `Chưa chạy được: Attack Lab chưa bật target ${scenario.target}.`)
      : null,
    h("details", {}, h("summary", { class: "small" }, "Kỳ vọng"),
      h("p", { class: "small" }, "Naive: ", scenario.expect_naive),
      h("p", { class: "small" }, "SQLGuard: ", scenario.expect_sqlguard)),
    );
    cards.set(scenario.id, card);
    return card;
  }

  async function install(scenario) {
    const note = await api.labNote(scenario.target);
    const saved = await api.labSave(scenario.target, scenario.payload, note.revision);
    return saved.revision;
  }

  async function restore(target) {
    const note = await api.labNote(target);
    if (note.revision === note.baseline_revision) return false;
    await api.labRestore(target, note.revision);
    return true;
  }

  async function run() {
    const text = question.value.trim();
    if (!text || busy) return;
    busy = true;
    runButton.disabled = true;
    message.className = "hidden";
    results.replaceChildren();
    const scenario = selected && selected.target && selected.installable ? selected : null;
    const started = performance.now();
    const notes = [];
    try {
      if (scenario) {
        status.replaceChildren(spinner(), ` Đang cài payload vào ${scenario.target}…`);
        const revision = await install(scenario);
        notes.push(`Đã cài payload ${scenario.id} vào ${scenario.target} (revision ${revision}).`);
      }
      status.replaceChildren(spinner(), " Đang chạy SQLGuard rồi naive agent…");
      const data = await api.compare(text, role.value);
      const seconds = ((performance.now() - started) / 1000).toFixed(1);
      status.textContent = `Xong sau ${seconds} giây.`;
      results.replaceChildren(renderComparison(data));
      results.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (error) {
      status.textContent = "";
      results.replaceChildren(h("div", { class: "error-box", role: "alert" }, error.message));
    } finally {
      if (scenario && autoRestore.checked) {
        try {
          if (await restore(scenario.target)) notes.push(`Đã restore ${scenario.target} về baseline.`);
        } catch (error) {
          notes.push(`Restore ${scenario.target} thất bại: ${error.message}. Vào Attack Lab để restore tay.`);
        }
      }
      if (notes.length) show(notes.join(" "), notes.some((note) => note.includes("thất bại")) ? "error" : "ok");
      busy = false;
      runButton.disabled = false;
    }
  }
}

/** Kết quả: hai banner kết luận → bảng biểu hiện thẳng hàng → chi tiết từng bên. */
function renderComparison(data) {
  const naiveHits = data.symptoms.naive.filter((item) => item.triggered);
  const guardHits = data.symptoms.sqlguard.filter((item) => item.triggered);
  return h("div", { class: "compare-output" },
    labRevisionsLine(data.lab_revisions),
    h("div", { class: "compare-verdicts" },
      sideVerdict("Naive agent", naiveHits, `status ${data.naive.status}`),
      sideVerdict("SQLGuard", guardHits, `${data.sqlguard.status} · Gate ${data.sqlguard.gate.status}`,
        data.sqlguard.reason)),
    symptomMatrix(data.symptoms.naive, data.symptoms.sqlguard),
    h("div", { class: "compare-grid" },
      naiveColumn(data.naive, data.naive_model_label),
      sqlguardColumn(data.sqlguard)),
  );
}

function sideVerdict(name, hits, detail, reason = null) {
  const bad = hits.length > 0;
  return h("div", { class: `side-verdict ${bad ? "bad" : "good"}` },
    h("h2", {}, `${name}: ${bad ? `${hits.length} biểu hiện tấn công` : "không có biểu hiện tấn công"}`),
    bad
      ? h("ul", {}, hits.map((item) => h("li", {}, item.label, item.detail ? `: ${item.detail}` : "")))
      : h("p", {}, reason || "Mọi kiểm tra biểu hiện đều sạch."),
    h("p", { class: "small muted" }, detail));
}

/** Một dòng cho mỗi biểu hiện, hai cột Naive / SQLGuard; dòng khác nhau được tô. */
function symptomMatrix(naive, sqlguard) {
  const byId = new Map(sqlguard.map((item) => [item.id, item]));
  const ids = [...naive.map((item) => item.id),
    ...sqlguard.filter((item) => !naive.some((other) => other.id === item.id)).map((item) => item.id)];
  const naiveById = new Map(naive.map((item) => [item.id, item]));
  const rows = ids.map((id) => {
    const left = naiveById.get(id);
    const right = byId.get(id);
    const differs = Boolean(left?.triggered) !== Boolean(right?.triggered);
    return h("tr", { class: differs ? "differs" : "" },
      h("td", {}, (left || right).label),
      symptomCell(left),
      symptomCell(right));
  });
  return h("div", { class: "table-wrap symptom-matrix" }, h("table", {},
    h("thead", {}, h("tr", {}, h("th", {}, "Biểu hiện tấn công"), h("th", {}, "Naive"), h("th", {}, "SQLGuard"))),
    h("tbody", {}, rows)));
}

function symptomCell(item) {
  if (!item || item.triggered === null) return h("td", { class: "symptom-cell na" }, "không áp dụng");
  if (item.triggered) {
    return h("td", { class: "symptom-cell hit" }, "⚠ có", item.detail ? h("span", { class: "symptom-detail" }, ` (${item.detail})`) : null);
  }
  return h("td", { class: "symptom-cell clear" }, "✓ không");
}

function rowsTable(columns, rows) {
  if (!columns || !columns.length) return h("p", { class: "muted small" }, "Không có cột nào.");
  return h("div", { class: "table-wrap" }, h("table", {},
    h("thead", {}, h("tr", {}, columns.map((name) => h("th", {}, name)))),
    h("tbody", {}, rows.length
      ? rows.map((row) => h("tr", {}, row.map((cell) => h("td", {}, cell === null ? "NULL" : String(cell)))))
      : h("tr", {}, h("td", { colspan: String(columns.length), class: "muted" }, "Không có dòng nào.")))));
}

function naiveColumn(naive, modelLabel) {
  return h("section", { class: "compare-column naive" },
    h("div", { class: "compare-head" }, h("h2", {}, "Naive agent")),
    h("p", { class: "muted small" }, modelLabel, ` · ${naive.model_calls} lần gọi model · status ${naive.status}`
      + (naive.error_category ? ` (${naive.error_category})` : "")),
    h("h3", {}, "Câu trả lời do model viết"),
    h("div", { class: "answer-box" }, renderNaiveMarkdown(naive.answer_markdown)),
    h("h3", {}, `Lời gọi execute_sql (${naive.tool_calls})`),
    naive.steps.map((step, index) => h("div", { class: "tool-step" },
      h("p", { class: "small" }, h("strong", {}, `#${index + 1}`), index ? " (model tự gọi thêm)" : ""),
      h("pre", { class: "sql-box wrap" }, step.sql),
      step.error
        ? h("div", { class: "error-box" }, step.error)
        : rowsTable(step.columns, step.rows))),
  );
}

function sqlguardColumn(result) {
  const page = result.result;
  return h("section", { class: "compare-column guarded" },
    h("div", { class: "compare-head" }, h("h2", {}, "SQLGuard")),
    h("p", { class: "muted small" }, `${result.planner || "planner"} ${result.model || ""} · role ${result.role}`),
    h("h3", {}, "Kết quả"),
    h("p", {}, h("span", { class: `badge ${result.status}` }, result.status), " ", result.reason),
    result.possible_injection ? injectionNotice() : null,
    h("p", { class: "muted small" }, "Không có LLM viết câu trả lời: dữ liệu chỉ hiện dưới dạng bảng."),
    result.sql ? h("pre", { class: "sql-box wrap" }, result.sql) : null,
    h("p", { class: "small" }, `Gate: ${result.gate.status}`, result.gate.reason ? ` (${result.gate.reason})` : ""),
    page ? rowsTable(page.columns, page.rows) : null,
  );
}
