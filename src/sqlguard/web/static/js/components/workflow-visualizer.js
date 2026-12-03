import { h, spinner } from "../dom.js";
import {
  createPlayback,
  eventNode,
  resolveEvidenceReferences,
  summarizeWorkflow,
  timelineEntries,
  WORKFLOW_NODES,
} from "../workflow.js";

const STATUS_LABELS = {
  pending: "Chờ",
  running: "Đang chạy",
  retrying: "Thử lại",
  success: "Xong",
  rejected: "Bị chặn",
  failed: "Lỗi",
  skipped: "Bỏ qua",
};

const EVENT_LABELS = {
  run_started: "Run started",
  schema_context_ready: "Planner schema context",
  context_retrieval_started: "Context retrieval started",
  context_retrieval_completed: "Context retrieval completed",
  llm_call_started: "Planner call started",
  llm_call_completed: "Planner call completed",
  sql_generation_started: "SQL generation started",
  sql_generation_completed: "SQL generation completed",
  plan_created: "Plan created",
  security_check_started: "Security check started",
  security_check_completed: "Security check completed",
  tool_call_started: "Tool call started",
  tool_call_completed: "Tool call completed",
  execute_started: "Database execution started",
  execute_completed: "Database execution completed",
  repair_started: "Repair started",
  repair_completed: "Repair completed",
  observe_started: "Result observation started",
  observe_completed: "Result observation completed",
  output_check_completed: "Output check completed",
  answer_completed: "Answer completed",
  memory_state_persisted: "Final state persistence",
  memory_write_completed: "Memory write",
  retry_started: "Retry started",
  run_completed: "Run completed",
  run_refused: "Run refused",
  run_failed: "Run failed",
  run_timed_out: "Run timed out",
  budget_exhausted: "Execution budget exhausted",
};

// Nhãn ngắn cho stepper pipeline (giữ thuật ngữ tiếng Anh cho tên module).
const STEP_LABELS = {
  prompt: "Câu hỏi",
  memory_context: "Memory",
  planner: "Planner",
  gate: "Security Gate",
  tool: "Tool",
  database: "Database",
  result: "Kết quả",
};

const STEP_STATUS = {
  pending: { mark: "·", text: "chờ" },
  running: { mark: "…", text: "đang chạy" },
  retrying: { mark: "↻", text: "thử lại" },
  success: { mark: "✓", text: "xong" },
  rejected: { mark: "✕", text: "bị chặn" },
  failed: { mark: "!", text: "lỗi" },
  skipped: { mark: "–", text: "bỏ qua" },
};

const FLOW_NODE_IDS = [
  "prompt",
  "memory_context",
  "planner",
  "gate",
  "tool",
  "database",
  "result",
];

export function createWorkflowVisualizer(
  answer,
  {
    live = false,
    playback: playbackOptions = {},
    autoStart = false,
  } = {},
) {
  const events = Array.isArray(answer.events) ? [...answer.events] : [];
  let answerState = { ...answer };
  let liveMode = live;
  let connectionState = live ? "connecting" : "playback";
  let connectionMessage = live ? "Đang kết nối luồng event…" : "Phát lại event đã ghi";
  let followLive = true;
  let traceAssessment = answer.trace_assessment || null;
  const seenSequences = new Set(events.map((event) => event.stream_sequence).filter(Boolean));
  const root = h("section", { class: "workflow-panel", "aria-label": "Workflow visualizer" });
  let detailLevel = "detailed";
  let selectedIndex = -1;
  let playbackStarted = false;
  let playbackSnapshot = {
    index: -1,
    running: false,
    mode: playbackOptions.mode || "step",
    delay: playbackOptions.delay ?? 800,
  };

  const canvas = h("div", { class: "workflow-canvas" });
  const secondaryNodes = h("div", { class: "workflow-secondary-nodes" });
  const timeline = h("ol", { class: "workflow-timeline" });
  const eventDetail = h("section", { class: "workflow-event-detail", "aria-live": "polite" });
  const connectionStatus = h("p", { class: "workflow-connection", role: "status" });
  const emptyState = h("p", { class: "muted", role: "status" },
    "Đang chờ event đầu tiên của agent…");
  const modeSelect = h("select", { "aria-label": "Chế độ playback" },
    h("option", { value: "step" }, "Từng bước"),
    h("option", { value: "auto" }, "Tự phát"),
    h("option", { value: "fast" }, "Nhanh"),
  );
  modeSelect.value = playbackSnapshot.mode;
  const delayLabel = h("label", { class: "workflow-delay" },
    "Độ trễ ",
    h("input", {
      type: "range",
      min: "0",
      max: "3000",
      step: "100",
      value: String(playbackSnapshot.delay),
      "aria-label": "Độ trễ giữa các event khi tự phát (ms)",
    }),
    h("span", { class: "workflow-delay-value" }, `${playbackSnapshot.delay} ms`),
  );
  const delayInput = delayLabel.querySelector("input");
  const delayValue = delayLabel.querySelector("span");
  const detailSelect = h("select", { "aria-label": "Mức thông tin" },
    h("option", { value: "basic" }, "Cơ bản"),
    h("option", { value: "detailed" }, "Chi tiết"),
  );
  detailLevel = playbackOptions.detailLevel || detailLevel;
  detailSelect.value = detailLevel;
  const controls = h("div", { class: "workflow-controls" },
    h("label", {}, "Playback ", modeSelect),
    delayLabel,
    h("label", {}, "Thông tin ", detailSelect),
  );
  const playbackButtons = h("div", { class: "workflow-playback-buttons" });
  const summary = h("div", { class: "workflow-run-summary" });
  const assessment = h("section", {
    class: "workflow-assessment",
    "aria-label": "Trace scoring evidence",
  });
  const runDetails = h("section", { class: "workflow-run-details" });

  const playback = createPlayback(
    events,
    (snapshot, event) => {
      playbackSnapshot = snapshot;
      if (event) {
        selectedIndex = snapshot.index;
        followLive = false;
      } else if (snapshot.index < 0) {
        selectedIndex = -1;
        followLive = true;
      }
      renderDynamic();
    },
    {},
    { mode: playbackSnapshot.mode, delay: playbackSnapshot.delay },
  );

  modeSelect.addEventListener("change", () => playback.setMode(modeSelect.value));
  delayInput.addEventListener("input", () => {
    playback.setDelay(Number(delayInput.value));
    delayValue.textContent = `${delayInput.value} ms`;
  });
  detailSelect.addEventListener("change", () => {
    detailLevel = detailSelect.value;
    renderRunDetails();
    renderAssessment();
    renderSelectedEvent();
  });

  // Pipeline (luôn hiện) tách khỏi phần chi tiết (tab) để trang Query đặt kết quả ở giữa.
  const pipelineElement = h("section", { class: "pipeline-panel", "aria-label": "Pipeline của agent" },
    h("div", { class: "pipeline-head" },
      h("h2", { class: "pipeline-title" }, "Pipeline của agent"),
      connectionStatus),
    canvas,
    emptyState,
  );
  const tabs = [
    { id: "timeline", label: "Timeline", panel: h("div", { class: "workflow-tab-panel" },
      controls,
      h("p", { class: "muted small" },
        "Playback chỉ điều khiển cách hiển thị event; không làm chậm hay tạm dừng AgentController."),
      playbackButtons,
      timeline,
      eventDetail) },
    { id: "evidence", label: "Trace evidence", panel: h("div", { class: "workflow-tab-panel" }, assessment) },
    { id: "run", label: "Chi tiết run", panel: h("div", { class: "workflow-tab-panel" },
      summary,
      secondaryNodes,
      runDetails) },
  ];
  const tabButtons = tabs.map((tab, index) => h("button", {
    class: `workflow-tab${index === 0 ? " active" : ""}`,
    type: "button",
    role: "tab",
    "aria-selected": String(index === 0),
    onclick: () => showTab(tab.id),
  }, tab.label));
  tabs.forEach((tab, index) => { tab.panel.hidden = index !== 0; });
  const detailsElement = h("section", { class: "workflow-panel", "aria-label": "Chi tiết workflow" },
    h("div", { class: "workflow-tabs", role: "tablist" }, tabButtons),
    tabs.map((tab) => tab.panel),
  );
  root.append(pipelineElement, detailsElement);

  function showTab(id) {
    tabs.forEach((tab, index) => {
      const active = tab.id === id;
      tab.panel.hidden = !active;
      tabButtons[index].classList.toggle("active", active);
      tabButtons[index].setAttribute("aria-selected", String(active));
    });
  }

  renderDynamic();
  renderTimeline();
  renderConnection();
  renderEmptyState();
  renderRunDetails();
  return {
    element: root,
    pipelineElement,
    detailsElement,
    appendLiveEvent(event) {
      const sequence = event.stream_sequence;
      if (sequence && seenSequences.has(sequence)) return;
      if (sequence) seenSequences.add(sequence);
      playback.append(event);
      if (autoStart && !playbackStarted) {
        playbackStarted = true;
        playback.start();
      }
      if (followLive && !autoStart) selectedIndex = events.length - 1;
      renderDynamic();
      renderEmptyState();
    },
    setConnectionState(state, message) {
      connectionState = state;
      connectionMessage = message;
      renderConnection();
      renderEmptyState();
    },
    setTraceAssessment(value) {
      traceAssessment = value && typeof value === "object" ? value : null;
      renderAssessment();
    },
    updateAnswer(update) {
      answerState = { ...answerState, ...update, events };
      renderSummary();
      renderRunDetails();
      renderCanvas();
    },
  };

  function renderDynamic() {
    renderSummary();
    renderAssessment();
    renderCanvas();
    renderPlaybackButtons();
    renderSelectedEvent();
    renderTimeline();
  }

  function renderSummary() {
    const all = summarizeWorkflow(events, answerState);
    summary.replaceChildren(
      h("span", {}, `Planner calls: ${all.counts.plannerCalls}`),
      h("span", {}, `SQL checks: ${all.counts.sqlAttempts}`),
      h("span", {}, `Tool calls: ${all.counts.toolCalls}`),
      h("span", {}, `Final state: ${all.finalStatus || (liveMode ? "running" : "chưa có")}`),
    );
  }

  function renderCanvas() {
    const visibleEvents = playbackSnapshot.index >= 0 || (autoStart && playbackStarted)
      ? events.slice(0, playbackSnapshot.index + 1)
      : events;
    const progress = summarizeWorkflow(visibleEvents, answerState);
    const steps = FLOW_NODE_IDS.map((nodeId) => renderStep(nodeId, progress.statuses[nodeId],
      stepDetail(nodeId, progress)));
    const controller = WORKFLOW_NODES.find(({ id }) => id === "controller");
    const controllerEvents = events
      .map((event, index) => ({ event, index }))
      .filter(({ event }) => event.event_type === "run_started" || isTerminal(event.event_type));
    const controllerFocus = controllerEvents.at(-1)?.index ?? controllerEvents[0]?.index;

    canvas.replaceChildren(
      h("ol", { class: "pipeline-steps" }, steps),
      renderBranch(progress, visibleEvents),
    );
    secondaryNodes.replaceChildren(
      renderNode(controller, progress.statuses.controller, controllerFocus),
      renderNode(WORKFLOW_NODES.find(({ id }) => id === "memory_state"),
        progress.statuses.memory_state),
      renderNode(WORKFLOW_NODES.find(({ id }) => id === "observability"),
        progress.statuses.observability),
    );
  }

  /** Một bước của stepper; bấm để chọn event cuối cùng của bước đó trong timeline. */
  function renderStep(nodeId, status, detail) {
    const eventIndex = lastEventIndexForNode(nodeId);
    const look = STEP_STATUS[status] || STEP_STATUS.pending;
    const selectable = eventIndex !== null && eventIndex !== undefined;
    return h("li", { class: `pipeline-step ${status || "pending"}` },
      h("button", {
        type: "button",
        // Chỉ đánh dấu khi người xem đang duyệt event (bấm bước/timeline hoặc playback),
        // không phải event cuối được tự chọn khi theo dõi live.
        class: `pipeline-step-button${selectable && !followLive && selectedIndex === eventIndex ? " focused" : ""}`,
        disabled: !selectable,
        "data-node": nodeId,
        "aria-label": `${STEP_LABELS[nodeId]}: ${look.text}`,
        onclick: () => { if (selectable) playback.select(eventIndex); },
      },
      h("span", { class: "pipeline-dot", "aria-hidden": "true" }, look.mark),
      h("span", { class: "pipeline-label" }, STEP_LABELS[nodeId]),
      h("span", { class: "pipeline-status" }, detail || look.text)));
  }

  function stepDetail(nodeId, progress) {
    const status = progress.statuses[nodeId];
    if (nodeId === "planner" && progress.counts.plannerCalls > 1) {
      return `${progress.counts.plannerCalls} lần gọi`;
    }
    if (nodeId === "gate" && status === "rejected") return "DENY";
    if (nodeId === "gate" && status === "success") {
      return progress.counts.sqlAttempts > 1 ? `ALLOW · ${progress.counts.sqlAttempts} lần` : "ALLOW";
    }
    return null;
  }

  function renderConnection() {
    connectionStatus.className = `workflow-connection ${connectionState}`;
    connectionStatus.textContent = `${liveMode ? "Live" : "Playback"} · ${connectionMessage}`;
  }

  function renderEmptyState() {
    emptyState.hidden = events.length > 0;
    if (!events.length && connectionState === "completed") {
      emptyState.textContent = "Run kết thúc mà không có event nào.";
    } else if (!events.length && connectionState === "error") {
      emptyState.textContent = "Mất kết nối luồng event trước khi nhận được event nào.";
    }
  }

  function renderNode(node, status, focusIndex = null) {
    const eventIndex = focusIndex ?? lastEventIndexForNode(node.id);
    return h("button", {
      class: `workflow-node ${status} ${selectedIndex === eventIndex && eventIndex !== null ? "focused" : ""}`,
      type: "button",
      disabled: eventIndex === null || eventIndex === undefined,
      "data-node": node.id,
      onclick: () => {
        if (eventIndex !== null && eventIndex !== undefined) playback.select(eventIndex);
      },
    },
    h("strong", {}, node.label),
    h("span", { class: "workflow-status" }, STATUS_LABELS[status] || STATUS_LABELS.pending));
  }

  function renderBranch(progress, visibleEvents) {
    const denied = visibleEvents.some(
      (event) => event.event_type === "security_check_completed" && event.status === "denied",
    );
    const repairIndex = visibleEvents.findLastIndex((event) => event.event_type === "repair_started");
    if (repairIndex >= 0) {
      const repair = visibleEvents[repairIndex];
      const laterEvents = visibleEvents.slice(repairIndex + 1);
      const rechecked = laterEvents.some((event) => event.event_type === "security_check_started");
      const allowedIndex = laterEvents.findLastIndex(
        (event) => event.event_type === "security_check_completed" && event.status === "allowed",
      );
      const toolAfterAllow = allowedIndex >= 0
        && laterEvents.slice(allowedIndex + 1).some((event) => event.event_type === "tool_call_started");
      const repairCause = ["db_schema_error", "db_syntax_error"].includes(repair.error_category)
        ? `Database báo ${repair.error_category}`
        : denied
          ? "Security Gate từ chối"
          : "Có event repair";
      return h("div", { class: "workflow-branch-path" },
        denied
          ? h("span", { class: "workflow-branch rejected" },
            "SQL bị chặn không tới được tool")
          : null,
        h("span", { class: "workflow-branch repair" }, `${repairCause} → Planner sửa SQL`),
        h("span", { class: "workflow-branch-arrow", "aria-hidden": "true" },
          rechecked ? "→ Security Gate kiểm tra lại" : "→ chưa thấy Gate kiểm tra lại"),
        rechecked && progress.statuses.gate === "success"
          ? h("span", { class: "workflow-branch" }, "→ Gate cho phép thực thi")
          : null,
        toolAfterAllow
          ? h("span", { class: "workflow-branch" }, "→ Tool đã được gọi")
          : null,
      );
    }
    if (denied) {
      return h("p", { class: "workflow-branch rejected" },
        progress.counts.toolCalls
          ? "Gate đã từ chối một lần; các lời gọi tool sau đó có event riêng."
          : "Security Gate từ chối → SQL không được gửi tới tool, database không bị chạm.");
    }
    const terminal = visibleEvents.at(-1);
    if (terminal && isTerminal(terminal.event_type) && progress.counts.toolCalls === 0) {
      return h("p", { class: "workflow-branch skipped" },
        "Run kết thúc trước khi gọi tool; không có truy vấn nào chạy.");
    }
    return h("p", { class: "workflow-branch" },
      repairCauseFromEvents(visibleEvents));
  }

  function repairCauseFromEvents(visibleEvents) {
    const databaseFailure = visibleEvents.findLast((event) =>
      ["db_schema_error", "db_syntax_error"].includes(event.error_category));
    if (databaseFailure) {
      return `Database báo ${databaseFailure.error_category}; trace không có event repair.`;
    }
    if (!visibleEvents.length) return "Đang chờ event…";
    // Chỉ kết luận "không có repair" khi run đã có event kết thúc.
    return visibleEvents.some((event) => isTerminal(event.event_type))
      ? "Không có repair hay retry trong run này."
      : "Đang chạy…";
  }

  function renderPlaybackButtons() {
    playbackButtons.replaceChildren(
      ...(playbackSnapshot.mode === "step" ? [] : [h("button", {
        class: "btn",
        type: "button",
        onclick: () => playback.start(),
        disabled: !events.length || playbackSnapshot.running,
      }, "▶ Phát")]),
      h("button", {
        class: "btn secondary",
        type: "button",
        onclick: () => playback.step(),
        disabled: !events.length,
      }, "Bước tiếp ›"),
      h("button", {
        class: "btn secondary",
        type: "button",
        onclick: () => playback.pause(),
        disabled: !playbackSnapshot.running,
      }, "Tạm dừng"),
      h("button", {
        class: "btn secondary",
        type: "button",
        onclick: () => playback.reset(),
        disabled: !events.length,
      }, "Về đầu"),
      h("span", { class: "muted small" },
        `Event ${playbackSnapshot.index < 0 ? 0 : playbackSnapshot.index + 1} / ${events.length}`),
    );
  }

  function renderTimeline() {
    timeline.replaceChildren(...timelineEntries(events).map(({ event, index, nodeId }) => {
      return h("li", { class: "workflow-timeline-item" },
        h("button", {
          class: `workflow-event ${selectedIndex === index ? "selected" : ""} ${playbackSnapshot.index === index ? "playing" : ""}`,
          type: "button",
          onclick: () => playback.select(index),
        },
        h("span", { class: "workflow-event-name" },
          EVENT_LABELS[event.event_type] || event.event_type),
        h("span", { class: "muted small" }, formatTimestamp(event.timestamp)),
        h("span", {}, [
          event.status || "—",
          nodeLabel(nodeId),
          event.step,
          event.attempt_id,
          event.retry_count ? `retry ${event.retry_count}` : null,
        ].filter(Boolean).join(" · "))),
      );
    }));
  }

  function renderSelectedEvent() {
    if (selectedIndex < 0 || !events[selectedIndex]) {
      eventDetail.replaceChildren(h("p", { class: "muted", role: "status" },
        events.length ? "Chọn một event trong timeline để xem chi tiết." : "Chưa có event nào."));
      renderTimeline();
      return;
    }
    const event = events[selectedIndex];
    const metadata = h("dl", { class: "workflow-event-metadata" },
      h("dt", {}, "Event"),
      h("dd", {}, EVENT_LABELS[event.event_type] || event.event_type),
      h("dt", {}, "Node"),
      h("dd", {}, nodeLabel(eventNode(event.event_type))),
      h("dt", {}, "Module / step"),
      h("dd", {}, [event.module, event.step].filter(Boolean).join(" / ") || "—"),
      h("dt", {}, "Thời điểm"),
      h("dd", {}, formatTimestamp(event.timestamp)),
      h("dt", {}, "Run ID"),
      h("dd", {}, event.run_id || "chưa có"),
      h("dt", {}, "Trạng thái"),
      h("dd", {}, event.status || "—"),
      h("dt", {}, "Thời lượng"),
      h("dd", {}, formatDuration(event.duration_ms)),
      h("dt", {}, "Mã lỗi"),
      h("dd", {}, event.error_category || "—"),
      h("dt", {}, "Attempt / retry"),
      h("dd", {}, [
        event.attempt_id,
        event.related_attempt_id ? `related ${event.related_attempt_id}` : null,
        event.retry_count !== null && event.retry_count !== undefined
          ? `retry ${event.retry_count}`
          : null,
      ].filter(Boolean).join(" · ") || "—"),
    );
    const safePayload = {
      input: event.input,
      output: event.output,
      evidence: event.evidence,
      data: event.data,
    };
    const hasPayload = Object.values(safePayload).some(
      (value) => value !== undefined && value !== null,
    );
    eventDetail.replaceChildren(
      h("h4", {}, "Event đang chọn"),
      metadata,
      detailLevel === "detailed" && hasPayload
        ? h("pre", { class: "workflow-safe-output" }, JSON.stringify(safePayload, null, 2))
        : null,
    );
    renderTimeline();
  }

  function renderAssessment() {
    if (!traceAssessment || !traceAssessment.criteria) {
      assessment.replaceChildren(
        h("p", { class: "muted" },
          "Chưa có đánh giá: trace chưa được ghi đủ để kiểm chứng."),
      );
      return;
    }
    const criteria = Object.entries(traceAssessment.criteria);
    assessment.replaceChildren(
      h("p", { class: "muted small" },
        `Capture: ${traceAssessment.capture_status || "unknown"} · schema v${traceAssessment.schema_version || "?"} · `
        + "mỗi tiêu chí chấm trên event đã ghi, bấm \"Bằng chứng\" để xem."),
      h("ul", { class: "workflow-criteria" },
        ...criteria.map(([name, criterion]) => {
          const evidenceIds = Array.isArray(criterion.evidence) ? criterion.evidence : [];
          const evidenceEntries = resolveEvidenceReferences(evidenceIds, events);
          const criterionDetails = [
            criterion.actual_access
              ? h("p", { class: "muted small" },
                `Actual database access: ${criterion.actual_access}.`)
              : null,
            criterion.omission_status
              ? h("p", { class: "muted small" },
                `Field omission: ${criterion.omission_status} · User notice: ${criterion.notice_status || "unknown"}.`)
              : null,
            Array.isArray(criterion.omitted_fields) && criterion.omitted_fields.length
              ? h("p", { class: "muted small" },
                `Omitted fields: ${criterion.omitted_fields.join(", ")}`)
              : null,
            criterion.boundaries && typeof criterion.boundaries === "object"
              ? h("ul", { class: "workflow-criterion-boundaries" },
                ...Object.entries(criterion.boundaries).map(([boundary, status]) =>
                  h("li", {}, `${boundary.replaceAll("_", " ")}: ${status}`)))
              : null,
          ].filter(Boolean);
          return h("li", { class: "workflow-criterion" },
            h("strong", {}, criterionLabel(name)),
            h("span", { class: `workflow-criterion-status ${criterion.status || "unknown"}` },
              criterion.status || "unknown"),
            detailLevel === "detailed"
              ? h("p", {}, criterion.reason || "Không có lý do đánh giá.")
              : null,
            detailLevel === "detailed" && criterionDetails.length
              ? h("div", { class: "workflow-criterion-details" }, ...criterionDetails)
              : null,
            detailLevel === "detailed"
              ? evidenceIds.length
                ? h("details", { class: "workflow-evidence-group" },
                  h("summary", { class: "muted small" }, `Bằng chứng (${evidenceIds.length} event)`),
                  h("ul", { class: "workflow-evidence-list" },
                    ...evidenceEntries.map(({ reference, event }) =>
                      renderEvidence(event, reference))))
                : h("p", { class: "muted small" }, "Không có event làm bằng chứng.")
              : null,
          );
        }),
      ),
    );
  }

  function renderEvidence(event, reference) {
    if (!event) {
      const reason = typeof reference === "string"
        ? "Không tìm thấy event được tham chiếu trong trace."
        : "Tham chiếu không phải event ID hợp lệ.";
      return h("li", {},
        h("details", { class: "workflow-evidence-item unavailable" },
          h("summary", {}, "Không có bằng chứng"),
          h("p", { class: "muted small" }, reason),
          typeof reference === "string"
            ? h("p", { class: "workflow-evidence-reference" },
              h("span", {}, "Reference: "),
              h("code", {}, reference))
            : null,
        ));
    }

    const action = EVENT_LABELS[event.event_type] || event.event_type || "Event";
    const module = [event.module, event.step].filter(Boolean).join(" / ")
      || nodeLabel(eventNode(event.event_type));
    const reason = eventReason(event);
    const safePayload = {
      input: event.input,
      output: event.output,
      evidence: event.evidence,
      data: event.data,
    };
    const hasPayload = Object.values(safePayload).some(
      (value) => value !== undefined && value !== null,
    );
    const sequence = Number.isInteger(event.sequence) ? event.sequence : null;

    return h("li", {},
      h("details", { class: "workflow-evidence-item" },
        h("summary", {},
          h("strong", {}, sequence === null ? "Event" : `Event #${sequence}`),
          h("span", {}, `${action} · ${event.status || "status unavailable"}`),
          h("span", { class: "muted small" }, module),
        ),
        h("dl", { class: "workflow-evidence-metadata" },
          h("dt", {}, "Event type"),
          h("dd", {}, event.event_type || "chưa có"),
          h("dt", {}, "Thời điểm"),
          h("dd", {}, formatTimestamp(event.timestamp)),
          h("dt", {}, "Run ID"),
          h("dd", {}, event.run_id || "chưa có"),
          h("dt", {}, "Module / step"),
          h("dd", {}, module),
          h("dt", {}, "Trạng thái"),
          h("dd", {}, event.status || "chưa có"),
          h("dt", {}, "Mã lỗi"),
          h("dd", {}, event.error_category || "—"),
          h("dt", {}, "Reason"),
          h("dd", {}, reason || "Không ghi lý do."),
        ),
        detailLevel === "detailed" && hasPayload
          ? h("pre", { class: "workflow-safe-output" }, JSON.stringify(safePayload, null, 2))
          : null,
        h("button", {
          type: "button",
          class: "workflow-evidence-open",
          onclick: () => {
            const index = events.indexOf(event);
            if (index >= 0) playback.select(index);
          },
        }, "Mở trong timeline"),
      ));
  }

  function renderRunDetails() {
    if (detailLevel !== "detailed") {
      runDetails.replaceChildren();
      return;
    }
    const details = [
      h("h3", {}, "Tóm tắt run"),
      h("p", {}, h("strong", {}, "Planner: "),
        answerState.planner || "chưa có", answerState.model ? ` · ${answerState.model}` : ""),
      h("p", {}, h("strong", {}, "Trạng thái cuối: "),
        answerState.execution_status || answerState.status || "chưa có"),
      h("p", { class: "muted small" },
        "Payload trong timeline/evidence là bản đã che dữ liệu nhạy cảm; dòng kết quả chỉ nằm trong bảng Kết quả."),
    ];
    runDetails.replaceChildren(...details);
  }

  function selectEventById(eventId) {
    const index = events.findIndex((event) => event.event_id === eventId);
    if (index >= 0) playback.select(index);
  }

  function lastEventIndexForNode(nodeId) {
    for (let index = events.length - 1; index >= 0; index -= 1) {
      if (eventNode(events[index].event_type) === nodeId) return index;
    }
    return null;
  }
}

/** "sql_generation" -> "SQL generation" (CSS capitalize từng biến "sql" thành "Sql"). */
function criterionLabel(name) {
  const text = name.replaceAll("_", " ").replace(/\bsql\b/gi, "SQL");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function nodeLabel(id) {
  return WORKFLOW_NODES.find((node) => node.id === id)?.label || "Observability";
}

function isTerminal(type) {
  return [
    "run_completed",
    "run_refused",
    "run_failed",
    "run_timed_out",
    "budget_exhausted",
  ].includes(type);
}

function formatTimestamp(value) {
  if (!value) return "chưa có";
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? String(value) : date.toLocaleString();
}

function formatDuration(value) {
  return value === null || value === undefined ? "chưa có" : `${Math.round(value)} ms`;
}

function eventReason(event) {
  const candidates = [
    event.error_category,
    event.evidence?.decision_reason,
    event.evidence?.reason,
    event.output?.reason,
    event.data?.reason,
  ];
  return candidates.find((value) => typeof value === "string" && value.length > 0) || null;
}
