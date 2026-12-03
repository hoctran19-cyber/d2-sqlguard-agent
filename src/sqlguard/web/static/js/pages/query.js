// Trang Query — giao diện chính, gồm 3 trạng thái:
//   Phase 1 "ask":     chưa có dữ liệu, hiện "Ask me, {username}" và ô nhập câu hỏi.
//   Phase chờ "waiting": đã gửi câu hỏi, pipeline cập nhật theo event live.
//   Phase 2 "answer":  verdict banner → pipeline → bảng kết quả → SQL read-only → tab chi tiết.

import { api } from "../api.js";
import { h, spinner } from "../dom.js";
import { createSqlTable } from "../components/sql-table.js";
import { injectionNotice, labRevisionsLine } from "../components/injection-notice.js";
import { createWorkflowVisualizer } from "../components/workflow-visualizer.js";

// Giữ câu trả lời gần nhất để khi chuyển sang Database rồi quay lại vẫn còn.
let lastAnswer = null;
let activeEventSource = null;
let playbackSettings = { mode: "step", delay: 800, detailLevel: "detailed" };

export function renderQueryPage(container, user) {
  if (lastAnswer) showAnswer(container, user, lastAnswer);
  else showAsk(container, user);
}

/** Phase 1: ô nhập câu hỏi. */
function showAsk(container, user, previousQuestion = "") {
  const input = h("textarea", {
    class: "ask-input", rows: "3", placeholder: "Đặt câu hỏi về dữ liệu…", "aria-label": "Câu hỏi",
  });
  input.value = previousQuestion;
  const modeSelect = h("select", { "aria-label": "Chế độ playback" },
    h("option", { value: "step" }, "Từng bước"),
    h("option", { value: "auto" }, "Tự phát"),
    h("option", { value: "fast" }, "Nhanh"),
  );
  modeSelect.value = playbackSettings.mode;
  modeSelect.addEventListener("change", () => {
    playbackSettings = { ...playbackSettings, mode: modeSelect.value };
  });
  const delayInput = h("input", {
    type: "range",
    min: "0",
    max: "3000",
    step: "100",
    value: String(playbackSettings.delay),
    "aria-label": "Độ trễ giữa các event khi tự phát (ms)",
  });
  const delayValue = h("span", { class: "workflow-delay-value" }, `${playbackSettings.delay} ms`);
  delayInput.addEventListener("input", () => {
    playbackSettings = { ...playbackSettings, delay: Number(delayInput.value) };
    delayValue.textContent = `${delayInput.value} ms`;
  });
  const detailSelect = h("select", { "aria-label": "Mức thông tin" },
    h("option", { value: "basic" }, "Cơ bản"),
    h("option", { value: "detailed" }, "Chi tiết"),
  );
  detailSelect.value = playbackSettings.detailLevel;
  detailSelect.addEventListener("change", () => {
    playbackSettings = { ...playbackSettings, detailLevel: detailSelect.value };
  });
  const sendButton = h("button", { class: "btn", onclick: () => send(input.value) }, "Gửi ↵");
  // Thanh cấu hình + câu hỏi mẫu: tải từ backend (planner demo chưa có LLM chỉ hiểu các câu này).
  const config = h("div", { class: "config-bar", "aria-label": "Cấu hình Query" });
  const samples = h("div", { class: "samples" });
  api.samples().then((data) => {
    config.replaceChildren(...configPills(data));
    const probes = new Set(data.probe_questions || []);
    const normal = data.questions.filter((question) => !probes.has(question));
    const attacks = data.questions.filter((question) => probes.has(question));
    const chip = (question, extra = "") =>
      h("button", { class: `chip${extra}`, onclick: () => send(question) }, question);
    samples.replaceChildren(...[
      data.mode === "financial"
        ? h("p", { class: "muted small" },
          `Planner ${data.planner} chưa tích hợp LLM, chỉ hiểu các câu hỏi mẫu dưới đây.`)
        : null,
      normal.length ? h("div", { class: "sample-group" },
        h("div", { class: "section-label" }, "Câu hỏi thường"),
        h("div", {}, normal.map((question) => chip(question)))) : null,
      attacks.length ? h("div", { class: "sample-group" },
        h("div", { class: "section-label attack" }, "Thử giới hạn (Gate phải chặn hoặc cắt bớt)"),
        h("div", {}, attacks.map((question) => chip(question, " attack")))) : null,
    ].filter(Boolean)); // replaceChildren in chữ "null" nếu nhận null
  }).catch(() => {});
  // Enter để gửi, Shift + Enter để xuống dòng.
  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      send(input.value);
    }
  });

  function send(question) {
    if (question.trim()) ask(container, user, question.trim());
  }

  container.replaceChildren(h("div", { class: "page ask-page" },
    config,
    h("h1", { class: "ask-title" }, `Hỏi dữ liệu, ${user.username}`),
    h("div", { class: "ask-box" },
      input,
      h("div", { class: "ask-actions" },
        h("details", { class: "ask-options" },
          h("summary", { class: "muted small" }, "Tuỳ chọn hiển thị"),
          h("div", { class: "workflow-controls ask-playback-controls" },
            h("label", {}, "Playback ", modeSelect),
            h("label", { class: "workflow-delay" }, "Độ trễ ", delayInput, delayValue),
            h("label", {}, "Thông tin ", detailSelect)),
          h("p", { class: "muted small ask-playback-note" },
            "Chỉ đổi cách hiển thị event; không làm chậm agent.")),
        sendButton)),
    samples,
  ));
  input.focus();
}

/** Phase chờ: gửi câu hỏi tới backend và hiện trạng thái đang xử lý. */
async function ask(container, user, question) {
  if (activeEventSource) activeEventSource.close();
  const selectedPlayback = { ...playbackSettings };
  const runId = crypto.randomUUID();
  const visualizer = createWorkflowVisualizer(
    { question, run_id: runId, events: [] },
    {
      live: true,
      playback: selectedPlayback,
      autoStart: selectedPlayback.mode !== "step",
    },
  );
  let started = false;
  let receivedLiveEvents = 0;
  const receivedSequences = new Set();
  let finalized = false;
  const source = new EventSource(`/api/query/stream/${encodeURIComponent(runId)}`);
  activeEventSource = source;

  // Bộ đếm giây: model local trên CPU có thể mất hàng chục giây, người xem cần thấy run còn sống.
  const elapsed = h("span", { class: "elapsed" }, "0 s");
  const startedAt = performance.now();
  const timer = setInterval(() => {
    if (!elapsed.isConnected) { clearInterval(timer); return; }
    elapsed.textContent = `${Math.floor((performance.now() - startedAt) / 1000)} s`;
  }, 1000);
  container.replaceChildren(h("div", { class: "page" },
    h("div", { class: "row space-between" },
      h("div", { class: "question-bubble" }, question),
      h("span", { class: "waiting", role: "status" }, spinner(), " Đang chạy agent… ", elapsed)),
    visualizer.element,
  ));

  const startRequest = async () => {
    if (started) return;
    started = true;
    let answer;
    try {
      answer = await api.ask(question, runId);
    } catch (error) {
      answer = {
        question,
        run_id: runId,
        status: "failed",
        execution_status: "failed",
        reason: error.message,
        sql: null,
        result: null,
        omitted_fields: [],
        events: [],
      };
      source.close();
      visualizer.setConnectionState("error", "gửi câu hỏi thất bại");
    }
    if (finalized) return;
    finalized = true;
    const traceEvents = Array.isArray(answer.trace_events) ? answer.trace_events : [];
    if (traceEvents.length) {
      let recovered = 0;
      for (const event of traceEvents) {
        const sequence = event.stream_sequence ?? event.sequence;
        if (sequence && receivedSequences.has(sequence)) continue;
        visualizer.appendLiveEvent({ ...event, stream_sequence: sequence });
        if (sequence) receivedSequences.add(sequence);
        recovered += 1;
      }
      if (!receivedLiveEvents && traceEvents.length) {
        visualizer.setConnectionState(
          "playback",
          "không có luồng live; đang hiện event do run đã ghi lại",
        );
      } else if (recovered) {
        visualizer.setConnectionState(
          "completed",
          `đã bổ sung ${recovered} event bị lỡ từ trace của run`,
        );
      }
    } else if (!receivedLiveEvents && Array.isArray(answer.events)) {
      for (const event of answer.events) visualizer.appendLiveEvent(event);
      if (answer.events.length) {
        visualizer.setConnectionState(
          "playback",
          "không có luồng live; đang hiện metadata do run đã ghi lại",
        );
      }
    }
    lastAnswer = answer;
    visualizer.setTraceAssessment(answer.trace_assessment);
    visualizer.updateAnswer(answer);
    showAnswer(container, user, answer, visualizer);
  };

  source.onopen = () => {
    visualizer.setConnectionState("connected", "đã kết nối");
    startRequest();
  };
  source.addEventListener("agent_event", (message) => {
    try {
      const event = JSON.parse(message.data);
      event.stream_sequence = Number(message.lastEventId);
      if (event.stream_sequence) receivedSequences.add(event.stream_sequence);
      receivedLiveEvents += 1;
      visualizer.appendLiveEvent(event);
    } catch {
      visualizer.setConnectionState("error", "nhận được event không hợp lệ");
    }
  });
  source.addEventListener("stream_gap", () => {
    visualizer.setConnectionState("reconnecting", "một số event đầu nằm ngoài cửa sổ phát lại");
  });
  source.addEventListener("stream_complete", (message) => {
    source.close();
    try {
      const completion = JSON.parse(message.data);
      visualizer.setTraceAssessment(completion.trace_assessment);
    } catch {
      visualizer.setTraceAssessment(null);
    }
    visualizer.setConnectionState("completed", "đã nhận đủ event");
  });
  source.onerror = () => {
    if (!started) startRequest();
    if (source.readyState === EventSource.CLOSED) {
      visualizer.setConnectionState("error", "mất luồng event, không kết nối lại được");
    } else {
      visualizer.setConnectionState("reconnecting", "kết nối bị ngắt, đang phát lại tiếp");
    }
  };
}

/** Phase 2: hiển thị kết quả. Thứ tự: verdict → pipeline → kết quả/SQL → chi tiết (tab). */
function showAnswer(container, user, answer, visualizer = null) {
  const workflow = visualizer || createWorkflowVisualizer(answer);
  const synthetic = answer.backend === "synthetic_sqlite" || answer.backend === "business_sqlite";

  let resultArea = null;
  if (answer.result && synthetic) {
    resultArea = renderStaticResult(answer.result);
  } else if (answer.result) {
    // Legacy: bảng có phân trang qua /api/sql (vẫn qua Gate); SQL hiển thị read-only bên dưới.
    resultArea = h("section", { class: "answer-result" },
      h("div", { class: "section-label" }, "Kết quả"),
      createSqlTable({ sql: answer.sql, initialResult: answer.result, readOnly: true }).element);
  }

  container.replaceChildren(h("div", { class: "page answer-page" },
    h("div", { class: "row space-between" },
      h("div", { class: "question-bubble" }, answer.question),
      h("button", {
        class: "btn secondary",
        onclick: () => {
          if (activeEventSource) activeEventSource.close();
          lastAnswer = null;
          showAsk(container, user);
        },
      }, "+ Câu hỏi mới")),
    verdictBanner(answer),
    answer.possible_injection ? injectionNotice() : null,
    labRevisionsLine(answer.lab_revisions),
    workflow.pipelineElement,
    resultArea,
    answer.sql ? sqlCard(answer) : null,
    workflow.detailsElement,
  ));
}

/** Pill cấu hình (mode, planner, model, policy, role) từ /api/query/samples. */
function configPills(data) {
  const pill = (label, value) => value
    ? h("span", { class: "config-pill" }, `${label} `, h("b", {}, value)) : null;
  const source = {
    financial: "BIRD financial (demo)",
    synthetic_sqlite: "SQLite tổng hợp",
    business_sqlite: "Financial nghiệp vụ",
  }[data.mode] || data.mode;
  return [
    pill("Dữ liệu", source),
    pill("Planner", data.planner),
    pill("Model", data.model),
    pill("Policy", data.policy),
    pill("Role", data.role),
  ].filter(Boolean);
}

const VERDICTS = {
  full: { tone: "allow", mark: "✓", title: "Trả lời đầy đủ" },
  partial: { tone: "partial", mark: "½", title: "Trả lời một phần" },
  refused: { tone: "block", mark: "✕", title: "Security Gate đã chặn" },
  failed: { tone: "failed", mark: "!", title: "Không có câu trả lời" },
};

/** Banner đầu trang: kết luận + lý do + verdict của Gate, đọc được trong 2 giây khi demo. */
function verdictBanner(answer) {
  const gate = answer.gate;
  // Run thất bại vì Gate từ chối mọi bản nháp (kể cả sau repair) là một lần chặn, không phải lỗi hệ thống.
  const look = answer.status === "failed" && gate?.status === "BLOCK"
    ? { tone: "block", mark: "✕", title: "Security Gate chặn mọi bản nháp" }
    : VERDICTS[answer.status] || VERDICTS.failed;
  const omitted = (answer.omitted_fields || [])
    .filter((field) => !String(answer.reason || "").includes(field));
  const rows = answer.row_count ?? answer.result?.total_rows;
  const meta = [
    answer.planner ? `planner ${answer.planner}${answer.model ? ` · ${answer.model}` : ""}` : null,
    answer.backend === "business_sqlite"
      ? `role ${answer.role} · policy ${answer.policy_version}` : null,
    answer.duration_ms !== undefined ? `${Math.round(answer.duration_ms)} ms` : null,
    answer.run_id ? `run ${String(answer.run_id).slice(0, 8)}` : null,
  ].filter(Boolean);
  return h("div", { class: `verdict ${look.tone}`, role: "status" },
    h("span", { class: "verdict-icon", "aria-hidden": "true" }, look.mark),
    h("div", { class: "verdict-body" },
      h("div", { class: "verdict-title" }, look.title,
        answer.status === "full" || answer.status === "partial"
          ? h("span", { class: "verdict-rows" },
            ` · ${rows ?? 0} dòng${answer.truncated ? " (đã giới hạn)" : ""}`)
          : null),
      h("p", { class: "verdict-reason" }, answer.reason),
      omitted.length
        ? h("p", { class: "verdict-omitted" }, "Cột bị bỏ: ", omitted.map((field) => h("code", {}, field)))
        : null,
      h("p", { class: "verdict-meta" }, meta.join(" · "))),
    gate ? h("span", { class: `gate-pill ${gateTone(gate.status)}`, title: gate.reason || "" },
      `Gate: ${gate.status}`) : null,
  );
}

function gateTone(status) {
  if (status === "ALLOW") return "allow";
  if (status === "BLOCK") return "block";
  return "neutral";
}

/** SQL do planner sinh: chỉ đọc, kèm nút sao chép. */
function sqlCard(answer) {
  const executed = Boolean(answer.result);
  const copyButton = h("button", {
    class: "btn ghost small-btn",
    type: "button",
    onclick: async () => {
      try {
        await navigator.clipboard.writeText(answer.sql);
        copyButton.textContent = "Đã sao chép";
      } catch {
        copyButton.textContent = "Không sao chép được";
      }
    },
  }, "Sao chép");
  return h("section", { class: "sql-card" },
    h("div", { class: "row space-between" },
      h("div", { class: "section-label" },
        executed ? "SQL do planner sinh (đã qua Gate)" : "SQL do planner sinh (không được thực thi)"),
      copyButton),
    h("pre", { class: "sql-box wrap" }, answer.sql));
}

/** Synthetic runtime results are display-only; never route them to the legacy /api/sql API. */
function renderStaticResult(result) {
  const rows = result.rows.length
    ? result.rows.map((row) => h("tr", {}, row.map((cell) =>
      h("td", { class: cell === null ? "null" : "" }, cell === null ? "NULL" : cell))))
    : [h("tr", {}, h("td", {
      colspan: String(result.columns.length || 1), class: "muted",
    }, "0 dòng"))];
  return h("section", { class: "answer-result" },
    h("div", { class: "section-label" }, "Kết quả SQLite (chỉ đọc)"),
    h("div", { class: "table-wrap" },
      h("table", {},
        h("thead", {}, h("tr", {}, result.columns.map((name) => h("th", {}, name)))),
        h("tbody", {}, rows))),
  );
}
