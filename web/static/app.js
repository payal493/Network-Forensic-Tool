const select = document.querySelector("#evidence-select");
const runButton = document.querySelector("#run-analysis");
const message = document.querySelector("#message");
const results = document.querySelector("#results");
const startMonitoringButton = document.querySelector("#start-monitoring");
const stopMonitoringButton = document.querySelector("#stop-monitoring");
const liveStatus = document.querySelector("#live-status");
const state = {
  payload: null,
  sort: { key: "timestamp", direction: "asc" },
  live: {
    source: null,
    reconnectTimer: null,
    reconnectDelay: 1000,
    refresh: Promise.resolve(),
    generation: 0,
  },
};

function setMessage(text) {
  message.textContent = text || "";
}

async function getJson(url, options) {
  const response = await fetch(url, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}

function text(value, fallback = "—") {
  return value === null || value === undefined || value === "" ? fallback : String(value);
}

function readableTimestamp(value) {
  if (!value) return "—";
  const numericTimestamp = typeof value === "number"
    ? value
    : typeof value === "string" && /^\d+(?:\.\d+)?$/.test(value.trim())
      ? Number(value)
      : null;
  const parsed = new Date(
    numericTimestamp === null ? value : numericTimestamp * 1000
  );
  return Number.isNaN(parsed.getTime()) ? String(value) : parsed.toLocaleString();
}

function clearAndAppend(parent, children) {
  parent.replaceChildren(...children);
}

function renderEvidence(items) {
  select.replaceChildren();
  if (!items.length) {
    select.add(new Option("No evidence configured", ""));
    runButton.disabled = true;
    setMessage("Start the server with one or more --evidence CATEGORY=PATH options.");
    return;
  }

  items.forEach(item => select.add(new Option(
    `${item.category.toUpperCase()} · ${item.name}`, item.id
  )));
  runButton.disabled = false;
}

function rawConnectionRow(record, index) {
  return {
    record_id: record.record_id ?? index,
    timestamp: record.ts ?? record.ts_conn,
    source_ip: record["id.orig_h"],
    destination_ip: record["id.resp_h"],
    destination_port: record["id.resp_p"],
    protocol: record.proto,
    orig_bytes: record.orig_bytes,
    resp_bytes: record.resp_bytes,
    connection_state: record.conn_state,
    uid: record.uid,
    alert_categories: record.alert_categories || [],
    evidence: record,
  };
}

function livePayload(snapshot) {
  const report = snapshot.report || {
    summary: {},
    timeline: [],
    graph: {nodes: [], edges: []},
    alerts: {
      lateral_movement: [],
      exfiltration: [],
      dns_anomalies: [],
      ddos_flood: [],
      brute_force: [],
      port_scan: [],
      c2_beaconing: [],
      http_attacks: [],
    },
  };
  const alerts = snapshot.alerts || {};
  report.alerts = report.alerts || {};
  report.alerts.lateral_movement = alerts.lateral_movement || report.alerts.lateral_movement || [];
  report.alerts.exfiltration = alerts.exfiltration || report.alerts.exfiltration || [];
  report.alerts.dns_anomalies = alerts.dns_anomaly || report.alerts.dns_anomalies || [];
  report.alerts.ddos_flood = alerts.ddos_flood || report.alerts.ddos_flood || [];
  report.alerts.brute_force = alerts.brute_force || report.alerts.brute_force || [];
  report.alerts.port_scan = alerts.port_scan || report.alerts.port_scan || [];
  report.alerts.c2_beaconing = alerts.c2_beaconing || report.alerts.c2_beaconing || [];
  report.alerts.http_attacks = alerts.http_attacks || report.alerts.http_attacks || [];
  return {
    evidence: {category: "live", name: "Live Zeek monitoring"},
    metadata: {
      record_count: snapshot.record_counts?.connections || 0,
      timeline_event_count: report.timeline?.length || 0,
      alert_count: report.alerts.lateral_movement.length
        + report.alerts.exfiltration.length
        + report.alerts.dns_anomalies.length
        + report.alerts.ddos_flood.length
        + report.alerts.brute_force.length
        + report.alerts.port_scan.length
        + report.alerts.c2_beaconing.length
        + report.alerts.http_attacks.length,
      analysis_duration_ms: 0,
      limitations: ["Live state is retained in bounded in-memory windows."],
      detectors: snapshot.detectors || {},
      ingestion_status: snapshot.ingestion_status,
      dns_status: snapshot.dns_status,
    },
    connections: (snapshot.connections || []).map(rawConnectionRow),
    report,
  };
}

function setLiveStatus(snapshot) {
  const stateText = text(snapshot.state, "unknown");
  const ingestion = text(snapshot.ingestion_status, "not started");
  const dns = text(snapshot.dns_status, "unavailable");
  liveStatus.textContent = `Live monitoring: ${stateText} · ingestion: ${ingestion} · DNS: ${dns}`;
  liveStatus.className = `live-status ${stateText}`;
  startMonitoringButton.disabled = stateText === "running" || stateText === "stopping";
  stopMonitoringButton.disabled = stateText !== "running" && stateText !== "stopping";
  if (snapshot.last_error) {
    setMessage(snapshot.last_error);
  } else if (
    snapshot.state === "running" &&
    snapshot.ingestion_status === "completed" &&
    message.textContent.includes("conn.log is unavailable")
  ) {
    setMessage("");
  }
}

function applyLiveSnapshot(snapshot) {
  setLiveStatus(snapshot);
  if (snapshot.state === "stopped" && !snapshot.connections) return;
  renderReport(livePayload(snapshot));
}

function resetLiveDashboard() {
  state.live.refresh = Promise.resolve();
  results.classList.add("hidden");
  document.querySelector("#summary-cards").replaceChildren();
  document.querySelector("#metadata").replaceChildren();
  document.querySelector("#verdict-banner").replaceChildren();
  document.querySelector("#connection-rows").replaceChildren();
  document.querySelector("#connection-count").textContent = "";
  document.querySelector("#table-empty").classList.add("hidden");
  document.querySelector("#timeline").replaceChildren();
  document.querySelector("#timeline-wrapper").open = false;
  document.querySelector("#graph").replaceChildren();
  document.querySelector("#report-details").textContent = "";
  [
    "#lateral-alerts",
    "#exfil-alerts",
    "#dns-alerts",
    "#flood-alerts",
    "#brute-force-alerts",
    "#port-scan-alerts",
    "#c2-beaconing-alerts",
    "#http-alerts",
  ].forEach(selector => document.querySelector(selector).replaceChildren());
  document.querySelector("#graph-inspector").textContent =
    "Select a node or directed edge to inspect available evidence.";
  document.querySelector("#timeline-inspector").textContent =
    "Select a timeline event to inspect its underlying evidence.";
}

async function refreshLiveSnapshot(generation = state.live.generation) {
  const snapshot = await getJson("/api/live/snapshot");
  if (generation !== state.live.generation) return null;
  applyLiveSnapshot(snapshot);
  return snapshot;
}

function closeLiveEvents() {
  if (state.live.source) {
    state.live.source.close();
    state.live.source = null;
  }
}

function scheduleLiveReconnect() {
  if (state.live.reconnectTimer) return;
  state.live.reconnectTimer = window.setTimeout(async () => {
    state.live.reconnectTimer = null;
    try {
      const snapshot = await getJson("/api/live/status");
      applyLiveSnapshot(snapshot);
      if (snapshot.state === "running") connectLiveEvents();
    } catch (error) {
      setMessage(`Live status unavailable: ${error.message}`);
      scheduleLiveReconnect();
    }
  }, state.live.reconnectDelay);
  state.live.reconnectDelay = Math.min(state.live.reconnectDelay * 2, 30000);
}

function connectLiveEvents() {
  closeLiveEvents();
  const generation = state.live.generation;
  const source = new EventSource("/api/live/events");
  state.live.source = source;
  state.live.reconnectDelay = 1000;
  ["status", "new-record", "alert", "error", "heartbeat"].forEach(eventName => {
    source.addEventListener(eventName, async event => {
      if (eventName === "heartbeat") return;
      try {
        const data = JSON.parse(event.data);
        // Resolve SSE errors against the latest backend snapshot.
        // Do not display potentially stale event payloads directly.
        state.live.refresh = state.live.refresh
          .catch(() => undefined)
          .then(() => refreshLiveSnapshot(generation));
        await state.live.refresh;
      } catch (error) {
        setMessage(`Live update could not be applied: ${error.message}`);
      }
    });
  });
  source.onerror = () => {
    closeLiveEvents();
    scheduleLiveReconnect();
  };
}

function renderSummary(summary) {
  const metrics = [
    ["connection_count", "Total connections"],
    ["lateral_alert_count", "Lateral alerts"],
    ["exfil_alert_count", "Exfiltration alerts"],
    ["dns_alert_count", "DNS alerts"],
    ["flood_alert_count", "DDoS / SYN Flood Alerts"],
    ["brute_force_alert_count", "Brute Force Alerts"],
    ["port_scan_alert_count", "Port Scan Alerts"],
    ["c2_beaconing_alert_count", "C2 Beaconing Alerts"],
    ["http_alert_count", "HTTP Attack Alerts"],
    ["graph_edge_count", "Graph edges"],
  ];
  clearAndAppend(document.querySelector("#summary-cards"), metrics.map(([key, label]) => {
    const card = document.createElement("div");
    card.className = "metric";
    const labelNode = document.createElement("span");
    labelNode.className = "metric-label";
    labelNode.textContent = label;
    const valueNode = document.createElement("span");
    valueNode.className = "metric-value";
    valueNode.textContent = text(summary[key], "0");
    card.append(labelNode, valueNode);
    return card;
  }));
}

function renderVerdict(payload) {
  const statuses = payload.metadata?.detectors || {};
  const totalAlerts = Object.values(statuses)
    .reduce((total, detector) => total + (Number(detector?.alert_count) || 0), 0);
  const banner = document.querySelector("#verdict-banner");
  banner.className = `verdict-banner ${totalAlerts ? "has-alerts" : "no-alerts"}`;
  const heading = totalAlerts
    ? "Detector alerts require investigation"
    : "No detector alerts returned";
  const note = totalAlerts
    ? "This is a triage signal, not proof of compromise."
    : "Zero alerts is not evidence that the dataset is benign.";
  banner.replaceChildren();
  const title = document.createElement("strong");
  title.textContent = heading;
  const description = document.createElement("span");
  description.textContent = note;
  const statusesElement = document.createElement("div");
  statusesElement.className = "detector-statuses";
  Object.values(statuses).forEach(detector => {
    const safeDetector = detector || {};
    const detectorStatus = safeDetector.status || "unavailable";
    const detectorLabel = safeDetector.label || "Detector";
    const detectorReason = safeDetector.reason || "Detector status unavailable";
    const item = document.createElement("span");
    const statusText = detectorStatus === "completed"
      ? safeDetector.alert_count ? `completed · ${safeDetector.alert_count} alert(s)` : "completed · no alerts"
      : `${detectorStatus} · ${detectorReason}`;
    item.className = `detector-status ${detectorStatus}`;
    item.textContent = `${detectorLabel}: ${statusText}`;
    item.title = detectorReason;
    statusesElement.append(item);
  });
  banner.append(title, description, statusesElement);
}

function renderMetadata(payload) {
  const metadata = payload.metadata;
  const values = [
    ["Dataset", `${payload.evidence.category.toUpperCase()} · ${payload.evidence.name}`],
    ["Records", metadata.record_count],
    ["Timeline events", metadata.timeline_event_count],
    ["Alerts", metadata.alert_count],
    ["Analysis time", `${metadata.analysis_duration_ms} ms`],
  ];
  clearAndAppend(document.querySelector("#metadata"), values.map(([label, value]) => {
    const item = document.createElement("div");
    item.innerHTML = `<span class="metadata-label"></span><strong></strong>`;
    item.querySelector(".metadata-label").textContent = label;
    item.querySelector("strong").textContent = value;
    return item;
  }));
}

function normalizedAlertCategories(row) {
  return row.alert_categories || [];
}

function filterRows() {
  const values = {
    search: document.querySelector("#filter-search").value.trim().toLowerCase(),
    source: document.querySelector("#filter-source").value.trim().toLowerCase(),
    destination: document.querySelector("#filter-destination").value.trim().toLowerCase(),
    port: document.querySelector("#filter-port").value.trim().toLowerCase(),
    protocol: document.querySelector("#filter-protocol").value.trim().toLowerCase(),
    alert: document.querySelector("#filter-alert").value,
  };
  return state.payload.connections.filter(row => {
    const haystack = [
      row.timestamp, row.source_ip, row.destination_ip, row.destination_port,
      row.protocol, row.connection_state, row.uid,
    ].map(value => text(value, "").toLowerCase()).join(" ");
    const categories = normalizedAlertCategories(row);
    return (!values.search || haystack.includes(values.search)) &&
      (!values.source || text(row.source_ip, "").toLowerCase().includes(values.source)) &&
      (!values.destination || text(row.destination_ip, "").toLowerCase().includes(values.destination)) &&
      (!values.port || text(row.destination_port, "").toLowerCase().includes(values.port)) &&
      (!values.protocol || text(row.protocol, "").toLowerCase().includes(values.protocol)) &&
      (!values.alert || (values.alert === "none" ? !categories.length : categories.includes(values.alert)));
  });
}

function renderConnectionTable() {
  const rows = filterRows();
  const { key, direction } = state.sort;
  rows.sort((a, b) => {
    const left = text(a[key], "").toLowerCase();
    const right = text(b[key], "").toLowerCase();
    return (left < right ? -1 : left > right ? 1 : 0) * (direction === "asc" ? 1 : -1);
  });
  document.querySelector("#connection-count").textContent = `${rows.length} shown / ${state.payload.connections.length} total`;
  const target = document.querySelector("#connection-rows");
  clearAndAppend(target, rows.map(row => {
    const tr = document.createElement("tr");
    tr.tabIndex = 0;
    tr.addEventListener("click", () => selectConnectionEvidence(row));
    const values = [
      row.timestamp, row.source_ip, row.destination_ip, row.destination_port,
      row.protocol, `${text(row.orig_bytes, "0")} / ${text(row.resp_bytes, "0")}`,
      row.connection_state,
    ];
    values.forEach(value => {
      const td = document.createElement("td");
      td.textContent = value === row.timestamp ? readableTimestamp(value) : text(value);
      if (value === row.timestamp) td.title = text(value);
      tr.append(td);
    });
    const alertCell = document.createElement("td");
    alertCell.textContent = normalizedAlertCategories(row).join(", ") || "—";
    tr.append(alertCell);
    return tr;
  }));
  document.querySelector("#table-empty").classList.toggle("hidden", rows.length > 0);
}

function selectConnectionEvidence(row) {
  const inspector = document.querySelector("#timeline-inspector");
  inspector.className = "inspector";
  inspector.replaceChildren();
  const title = document.createElement("strong");
  title.textContent = `Connection ${text(row.uid, `record ${row.record_id}`)}`;
  const detail = document.createElement("pre");
  detail.textContent = JSON.stringify(row.evidence || row, null, 2);
  inspector.append(title, detail);
}

function renderTimeline(events) {
  const typeFilter = document.querySelector("#filter-event-type").value;
  const filtered = events.filter(event => !typeFilter || event.event_type === typeFilter);
  const target = document.querySelector("#timeline");
  const wrapper = document.querySelector("#timeline-wrapper");
  const hasDistinctEvents = filtered.some(event => event.event_type !== "connection");
  wrapper.classList.toggle("hidden", filtered.length === 0);
  wrapper.open = hasDistinctEvents;
  wrapper.querySelector("summary").textContent = hasDistinctEvents
    ? "Show timeline events"
    : "Show connection timeline (already listed above)";
  if (!filtered.length) {
    target.innerHTML = '<p class="empty-state">No timeline events match this filter.</p>';
    return;
  }
  clearAndAppend(target, filtered.map((event, index) => {
    const item = document.createElement("button");
    item.type = "button";
    item.className = `event ${event.event_type === "connection" ? "" : "alert"}`;
    item.innerHTML = '<span class="event-time"></span><span class="event-type"></span><span class="event-detail"></span>';
    item.querySelector(".event-time").textContent = readableTimestamp(event.timestamp);
    item.querySelector(".event-time").title = text(event.timestamp);
    item.querySelector(".event-type").textContent = event.event_type.replaceAll("_", " ");
    item.querySelector(".event-detail").textContent = [
      event.source_host, event.destination_ip, event.protocol,
    ].filter(Boolean).join(" → ") || text(event.explanation, "Evidence event");
    item.addEventListener("click", () => inspectTimelineEvent(event, index));
    return item;
  }));
}

function inspectTimelineEvent(event) {
  const inspector = document.querySelector("#timeline-inspector");
  inspector.className = "inspector";
  inspector.replaceChildren();
  const evidence = state.payload.connections.filter(row => {
    const uid = Array.isArray(event.evidence_uid) ? event.evidence_uid : [event.evidence_uid];
    return uid.includes(row.uid);
  });
  const heading = document.createElement("strong");
  heading.textContent = `${event.event_type.replaceAll("_", " ")} evidence`;
  const details = document.createElement("pre");
  details.textContent = JSON.stringify({
    event,
    matching_connections: evidence,
    note: evidence.length ? "Matched by Zeek UID." : "No matching connection UID is available for this event.",
  }, null, 2);
  inspector.append(heading, details);
}

function alertKey(alert, category) {
  const identity = alert.evidence_uid ||
    (alert.evidence_records || []).map(item => item.uid).filter(Boolean).join(",") ||
    `${alert.source_host || ""}|${alert.queried_domain || ""}|${alert.timestamp || ""}`;

  return `${category}:${identity}`;
}

function alertEvidence(alert, category) {
  const block = document.createElement("details");
  block.className = "alert-card";
  if (category === "http_attacks") {
    block.dataset.httpCategory = httpCategory(alert);
  }
  block.dataset.alertKey = alertKey(alert, category);

  renderAlertCard(block, alert, category);
  return block;
}

function httpCategory(alert) {
  const category = String(alert.category || "").replace(/^http_/, "");
  const labels = {
    sqli: "SQL Injection",
    xss: "XSS",
    directory_traversal: "Directory Traversal",
    directory_enumeration: "Directory Enumeration",
    request_flood: "HTTP Request Flood",
  };
  return category in labels ? category : "http";
}

function httpCategoryLabel(alert) {
  const labels = {
    sqli: "SQL Injection",
    xss: "XSS",
    directory_traversal: "Directory Traversal",
    directory_enumeration: "Directory Enumeration",
    request_flood: "HTTP Request Flood",
  };
  return labels[httpCategory(alert)] || "HTTP Indicator";
}

function renderAlertCard(block, alert, category) {
  block.replaceChildren();

  const summary = document.createElement("summary");
  if (category === "http_attacks") {
    const label = document.createElement("span");
    label.className = "http-category";
    label.textContent = httpCategoryLabel(alert);
    summary.append(label, document.createTextNode(
      `${text(alert.source_host, "Unknown source")} → ` +
      `${text(alert.destination_ip, "Unknown destination")}:` +
      `${text(alert.destination_port, "Unknown port")} · ` +
      `${text(alert.attempt_count, 0)} attempts`
    ));
  } else if (
    category === "brute_force"
    || category === "port_scan"
    || category === "c2_beaconing"
  ) {
    summary.textContent =
      `${text(alert.attempt_count, 0)} attempts · ` +
      `${text(alert.source_host, "Unknown source")} → ` +
      `${text(alert.destination_ip, "Unknown destination")}:` +
      `${text(alert.destination_port, "Unknown port")} · ` +
      `${text(alert.protocol, "Unknown protocol")}`;
  } else {
    summary.textContent = `${text(alert.source_host, "Unknown source")} · ${text(alert.protocol || alert.queried_domain, category)}`;
  }
  block.append(summary);

  if (
    category === "brute_force"
    || category === "port_scan"
    || category === "c2_beaconing"
    || category === "http_attacks"
  ) {
    const fields = document.createElement("div");
    fields.className = "alert-fields";
    [
      ["Source IP", alert.source_host],
      ["Destination IP", alert.destination_ip],
      ["Destination port", alert.destination_port],
      ["Attempts", alert.attempt_count],
      ["Scan type", alert.scan_type],
      ["Observed intervals", alert.observed_intervals?.join(", ")],
      ["Median interval", alert.median_interval_seconds],
      ["Interval CV", alert.interval_cv],
      ["Median deviation", alert.median_interval_deviation],
      ["Observation duration", alert.observation_duration_seconds],
      ["HTTP method", alert.method],
      ["URI", alert.uri],
      ["Detection rule", alert.rule],
      ["Severity", alert.severity],
      ["Unique ports", alert.unique_ports?.join(", ")],
      ["Unique destinations", alert.unique_destinations?.join(", ")],
      ["Detection window", alert.detection_window
        ? `${readableTimestamp(alert.detection_window.start)} – ${readableTimestamp(alert.detection_window.end)}`
        : null],
      ["Confidence", alert.confidence],
    ].forEach(([label, value]) => {
      if (value === null || value === undefined || value === "") return;
      const field = document.createElement("div");
      field.textContent = `${label}: ${value}`;
      fields.append(field);
    });
    block.append(fields);
  }

  if (category === "http_attacks") {
    const evidence = document.createElement("pre");
    evidence.textContent = JSON.stringify({
      reason: alert.reason,
      evidence_uids: alert.evidence_uids,
      evidence_record_ids: alert.evidence_record_ids,
      evidence_records: alert.evidence_records,
      correlated_connection_uids: alert.correlated_connection_uids,
    }, null, 2);
    block.append(evidence);
    return;
  }

  const body = document.createElement("pre");
  body.textContent = JSON.stringify(alert, null, 2);
  block.append(body);
}

function renderAlerts(report) {
  const statuses = state.payload?.metadata?.detectors || {};
  const alertGroups = [
    ["lateral-alerts", report.alerts.lateral_movement, "lateral_movement"],
    ["exfil-alerts", report.alerts.exfiltration, "exfiltration"],
    ["dns-alerts", report.alerts.dns_anomalies, "dns_anomaly"],
    ["flood-alerts", report.alerts.ddos_flood, "ddos_flood"],
    ["brute-force-alerts", report.alerts.brute_force, "brute_force"],
    ["port-scan-alerts", report.alerts.port_scan, "port_scan"],
    ["c2-beaconing-alerts", report.alerts.c2_beaconing, "c2_beaconing"],
    ["http-alerts", report.alerts.http_attacks, "http_attacks"],
  ];

  alertGroups.forEach(([id, alerts, detectorKey]) => {
    const target = document.querySelector(`#${id}`);

    const existingCards = new Map(
      [...target.querySelectorAll("details.alert-card")]
        .map(card => [card.dataset.alertKey, card])
    );

    if (!alerts.length) {
      const status = statuses[detectorKey];
      if (!status || typeof status !== "object") {
        target.textContent = "Detector status unavailable";
        return;
      }
      target.textContent = status.status === "skipped"
        ? `Not evaluated: ${status.reason}`
        : status.status === "failed"
          ? `Detector failed: ${status.reason}`
          : "Detector completed successfully and returned no alerts. This does not establish that the dataset is benign.";
      return;
    }

    for (const alert of alerts) {
      const key = alertKey(alert, id);
      let card = existingCards.get(key);

      if (card) {
        existingCards.delete(key);
        renderAlertCard(card, alert, detectorKey);
      } else {
        card = alertEvidence(alert, id);
        target.append(card);
      }
    }

    existingCards.forEach(card => card.remove());
  });
}

function renderGraph(graph) {
  const svg = document.querySelector("#graph");
  svg.replaceChildren();
  const nodes = graph.nodes || [];
  const edges = graph.edges || [];
  if (!nodes.length) {
    svg.innerHTML = '<text x="320" y="190">No graph evidence</text>';
    return;
  }
  const outgoing = new Set(edges.map(edge => String(edge.source)));
  const incoming = new Set(edges.map(edge => String(edge.destination)));
  const defs = document.createElementNS("http://www.w3.org/2000/svg", "defs");
  defs.innerHTML = '<marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="#52708e"/></marker>';
  svg.append(defs);
  const positions = new Map(nodes.map((node, index) => [
    String(node.id),
    { x: 70 + (index % 4) * 165, y: 70 + Math.floor(index / 4) * 145 },
  ]));
  edges.forEach(edge => {
    const source = positions.get(String(edge.source));
    const destination = positions.get(String(edge.destination));
    if (!source || !destination) return;
    const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
    line.classList.add("graph-edge");
    line.setAttribute("x1", source.x); line.setAttribute("y1", source.y);
    line.setAttribute("x2", destination.x); line.setAttribute("y2", destination.y);
    line.addEventListener("click", () => inspectGraphEdge(edge));
    svg.append(line);
  });
  positions.forEach((position, id) => {
    const group = document.createElementNS("http://www.w3.org/2000/svg", "g");
    group.classList.add("graph-node", outgoing.has(id) && !incoming.has(id) ? "source-node" : "destination-node");
    group.addEventListener("click", () => inspectGraphNode(id));
    const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
    circle.setAttribute("cx", position.x); circle.setAttribute("cy", position.y); circle.setAttribute("r", 28);
    const label = document.createElementNS("http://www.w3.org/2000/svg", "text");
    label.setAttribute("x", position.x); label.setAttribute("y", position.y + 4); label.textContent = id;
    group.append(circle, label);
    svg.append(group);
  });
}

function renderInspector(title, value) {
  const target = document.querySelector("#graph-inspector");
  target.className = "inspector";
  target.replaceChildren();
  const heading = document.createElement("strong");
  heading.textContent = title;
  const details = document.createElement("pre");
  details.textContent = JSON.stringify(value, null, 2);
  target.append(heading, details);
}

function inspectGraphEdge(edge) {
  renderInspector(`${edge.source} → ${edge.destination}`, {
    source: edge.source,
    destination: edge.destination,
    connections: edge.connections || [],
    latest_record: edge.uid ? {
      uid: edge.uid,
      timestamp: edge.ts,
      protocol: edge.proto,
      orig_bytes: edge.orig_bytes,
      resp_bytes: edge.resp_bytes,
    } : null,
  });
}

function inspectGraphNode(id) {
  const related = state.payload.report.graph.edges.filter(edge =>
    String(edge.source) === id || String(edge.destination) === id
  );
  renderInspector(`Host ${id}`, { host: id, related_edges: related });
}

function renderReport(payload) {
  state.payload = payload;
  const report = payload.report;
  document.querySelector("#evidence-title").textContent =
    `${payload.evidence.category.toUpperCase()} · ${payload.evidence.name}`;
  document.querySelector("#generated-at").textContent = `Generated ${report.generated_at}`;
  renderVerdict(payload);
  renderSummary(report.summary);
  renderMetadata(payload);
  renderConnectionTable();
  renderTimeline(report.timeline);
  renderAlerts(report);
  renderGraph(report.graph);
  document.querySelector("#report-details").textContent = JSON.stringify(report, null, 2);
  results.classList.remove("hidden");
}

document.querySelectorAll(".sort-button").forEach(button => {
  button.addEventListener("click", () => {
    const key = button.dataset.sort;
    state.sort = state.sort.key === key
      ? { key, direction: state.sort.direction === "asc" ? "desc" : "asc" }
      : { key, direction: "asc" };
    renderConnectionTable();
  });
});
document.querySelectorAll("#filter-search, #filter-source, #filter-destination, #filter-port, #filter-protocol, #filter-alert")
  .forEach(input => input.addEventListener("input", renderConnectionTable));
document.querySelector("#filter-event-type").addEventListener("change", () => {
  if (state.payload) renderTimeline(state.payload.report.timeline);
});

document.querySelector("#download-report").addEventListener("click", () => {
  if (!state.payload) return;
  const blob = new Blob([JSON.stringify(state.payload.report, null, 2)], { type: "application/json" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `${state.payload.evidence.category}-${state.payload.evidence.name}-report.json`;
  link.click();
  URL.revokeObjectURL(link.href);
});

async function initialize() {
  try {
    await getJson("/api/health");
    document.querySelector("#health-dot").style.background = "var(--cyan)";
    document.querySelector("#health-text").textContent = "Backend online";
    renderEvidence((await getJson("/api/evidence")).evidence);
    const live = await getJson("/api/live/status");
    setLiveStatus(live);
    if (live.state === "running") {
      await refreshLiveSnapshot();
      connectLiveEvents();
    }
  } catch (error) {
    setMessage(error.message);
    document.querySelector("#health-text").textContent = "Backend unavailable";
  }

  startMonitoringButton.addEventListener("click", async () => {
    startMonitoringButton.disabled = true;
    setMessage("Starting live monitoring...");
    state.live.generation += 1;
    closeLiveEvents();
    try {
      const snapshot = await getJson("/api/live/start", {method: "POST"});
      resetLiveDashboard();
      applyLiveSnapshot(snapshot);
      connectLiveEvents();
      setMessage("Live monitoring started.");
    } catch (error) {
      setMessage(error.message);
      startMonitoringButton.disabled = false;
    }
  });

  stopMonitoringButton.addEventListener("click", async () => {
    stopMonitoringButton.disabled = true;
    setMessage("Stopping live monitoring...");
    try {
      const snapshot = await getJson("/api/live/stop", {method: "POST"});
      closeLiveEvents();
      applyLiveSnapshot(snapshot);
      setMessage("Live monitoring stopped.");
    } catch (error) {
      setMessage(error.message);
      stopMonitoringButton.disabled = false;
    }
  });
}

runButton.addEventListener("click", async () => {
  if (!select.value) return;
  runButton.disabled = true;
  setMessage("Running existing analysis pipeline...");
  try {
    renderReport(await getJson("/api/analyze", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({evidence_id: select.value}),
    }));
    setMessage("Analysis complete. No files were written.");
  } catch (error) {
    setMessage(error.message);
  } finally {
    runButton.disabled = false;
  }
});

initialize();
