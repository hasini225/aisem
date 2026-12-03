// import React, { useState, useMemo, useEffect, useCallback } from 'react';
// import axios from 'axios';
// import './App1.css';

// const API_URL = (import.meta.env.VITE_API_URL || 'http://localhost:8000').replace(/\/+$/, '');
// const API_HOST = API_URL.replace(/^https?:\/\//, '');
// const MAX_UPLOAD_MB = Number(import.meta.env.VITE_MAX_UPLOAD_MB || 30);
// const PAGE_SIZES = [10, 25, 50, 100];
// const SEV_RANK = { high: 3, medium: 2, low: 1 };

// const DATASETS = [
//   { value: 'cicids2017', label: 'CICIDS2017 (Network Flows)' },
//   { value: 'nsl_kdd', label: 'NSL-KDD (Signatures)' },
//   { value: 'unsw_nb15', label: 'UNSW-NB15 (Modern Threats)' },
// ];

// const MODELS = [
//   { value: 'fcnn', label: 'FCNN (Deep Neural Net)' },
//   { value: 'cnn', label: '1D-CNN (Spatial Extraction)' },
//   { value: 'lstm', label: 'LSTM (Temporal Sequence)' },
//   { value: 'random_forest', label: 'Random Forest' },
//   { value: 'decision_tree', label: 'Decision Tree' },
//   { value: 'svm', label: 'Support Vector Machine' },
//   { value: 'knn', label: 'K-Nearest Neighbors' },
//   { value: 'naive_bayes', label: 'Naive Bayes' },
// ];

// const DATASET_SHORT = { cicids2017: 'CICIDS2017', nsl_kdd: 'NSL-KDD', unsw_nb15: 'UNSW-NB15' };
// const MODEL_SHORT = {
//   fcnn: 'FCNN', cnn: '1D-CNN', lstm: 'LSTM', random_forest: 'Random Forest',
//   decision_tree: 'Decision Tree', svm: 'SVM', knn: 'KNN', naive_bayes: 'Naive Bayes',
// };
// const TABS = [
//   ['feed', 'Threat feed'],
//   ['analytics', 'Analytics'],
//   ['compare', 'Model comparison'],
//   ['history', 'Scan history'],
// ];

// /* ---------- helpers ---------- */
// const num = (n) => Number(n ?? 0).toLocaleString();

// const formatBytes = (b) =>
//   b < 1024 * 1024 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1024 / 1024).toFixed(1)} MB`;

// const isNil = (v) => v === null || v === undefined || v === '';

// function compareValues(a, b) {
//   if (isNil(a) || isNil(b)) return isNil(a) === isNil(b) ? 0 : isNil(a) ? -1 : 1;
//   const x = Number(a);
//   const y = Number(b);
//   if (!Number.isNaN(x) && !Number.isNaN(y)) return x - y;
//   return String(a).localeCompare(String(b));
// }

// function csvCell(v) {
//   if (v === null || v === undefined) return '';
//   let s = String(v);
//   // Log text can be attacker-controlled: stop spreadsheets from running it as a formula
//   if (typeof v === 'string' && /^[=+\-@]/.test(v) && Number.isNaN(Number(v))) s = `'${s}`;
//   return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
// }

// function downloadText(filename, text, mime) {
//   const url = URL.createObjectURL(new Blob([text], { type: mime }));
//   const a = document.createElement('a');
//   a.href = url;
//   a.download = filename;
//   document.body.appendChild(a);
//   a.click();
//   a.remove();
//   URL.revokeObjectURL(url);
// }

// function toTimestamp(v) {
//   if (isNil(v)) return NaN;
//   if (typeof v === 'number') return v >= 1e11 ? v : v >= 1e9 ? v * 1000 : NaN; // epoch ms / s
//   return Date.parse(String(v));
// }

// function buildTimeline(threats, cols, bins = 24) {
//   for (const col of cols.filter((c) => /time|date|stamp/i.test(c))) {
//     const stamps = [];
//     for (const t of threats) {
//       const ts = toTimestamp(t.data[col]);
//       if (!Number.isNaN(ts)) stamps.push(ts);
//     }
//     if (stamps.length < 2 || stamps.length < threats.length * 0.8) continue;
//     let min = Infinity;
//     let max = -Infinity;
//     for (const ts of stamps) {
//       if (ts < min) min = ts;
//       if (ts > max) max = ts;
//     }
//     if (min === max) continue;
//     const counts = new Array(bins).fill(0);
//     for (const ts of stamps) {
//       counts[Math.min(bins - 1, Math.floor(((ts - min) / (max - min)) * bins))] += 1;
//     }
//     return { col, min, max, counts };
//   }
//   return null;
// }

// function findCategoricalCols(threats, cols) {
//   const sample = threats.slice(0, 5000);
//   return cols.filter((c) => {
//     if (c === 'predicted_status') return false;
//     const seen = new Set();
//     for (const t of sample) seen.add(String(t.data[c]));
//     if (sample.length > 1 && seen.size < 2) return false; // a constant column says nothing
//     if (sample.length >= 3 && seen.size === sample.length) return false; // looks like an ID
//     return seen.size <= 25 || seen.size <= sample.length * 0.5; // includes repeated ports and IPs
//   });
// }

// function parseCsvLine(line) {
//   const out = [];
//   let cur = '';
//   let quoted = false;
//   for (let i = 0; i < line.length; i += 1) {
//     const ch = line[i];
//     if (quoted) {
//       if (ch === '"') {
//         if (line[i + 1] === '"') {
//           cur += '"';
//           i += 1;
//         } else quoted = false;
//       } else cur += ch;
//     } else if (ch === '"') quoted = true;
//     else if (ch === ',') {
//       out.push(cur);
//       cur = '';
//     } else cur += ch;
//   }
//   out.push(cur);
//   return out;
// }

// async function readCsvHeader(file) {
//   const text = await file.slice(0, 256 * 1024).text();
//   return parseCsvLine(text.replace(/^\uFEFF/, '').split(/\r?\n/)[0]).map((c) => c.trim());
// }

// function errorMessage(err) {
//   const detail = err.response?.data?.detail;
//   if (typeof detail === 'string') return detail;
//   if (err.response?.status === 413) return 'The file is too large for the server.';
//   if (err.response) return 'The server rejected this request. Check the dataset, model and CSV file.';
//   if (err.code === 'ECONNABORTED') return 'The request timed out. The server may be starting up, so try again in a minute.';
//   return `Could not reach the backend at ${API_HOST}. If it is on a free plan it may still be waking up, so wait a minute and retry.`;
// }

// function topCounts(threats, col, n = 8) {
//   const m = new Map();
//   threats.forEach((t) => {
//     const k = String(t.data[col]);
//     m.set(k, (m.get(k) || 0) + 1);
//   });
//   return [...m.entries()]
//     .sort((a, b) => b[1] - a[1])
//     .slice(0, n)
//     .map(([label, value]) => ({ label, value }));
// }

// /* ---------- small presentational pieces ---------- */
// function SeverityBadge({ severity }) {
//   if (!severity) return <span className="badge-threat">Threat detected</span>;
//   return <span className={`sev sev--${severity}`}>{severity}</span>;
// }

// function SortHeader({ k, label, sortKey, sortDir, onSort }) {
//   const active = sortKey === k;
//   return (
//     <th aria-sort={active ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}>
//       <button type="button" className="th-btn" onClick={() => onSort(k)}>
//         <span>{label}</span>
//         <span className="th-arrow" aria-hidden="true">
//           {active ? (sortDir === 'asc' ? '▲' : '▼') : '↕'}
//         </span>
//       </button>
//     </th>
//   );
// }

// function BarList({ items }) {
//   const max = Math.max(1, ...items.map((i) => i.value));
//   return (
//     <ul className="bars">
//       {items.map((i) => (
//         <li key={i.label}>
//           <span className="bar-label" title={i.label}>{i.label}</span>
//           <span className="bar-track">
//             <span
//               className="bar-fill"
//               style={{ width: `${(i.value / max) * 100}%`, ...(i.color ? { '--bar': i.color } : {}) }}
//             />
//           </span>
//           <span className="bar-value">{num(i.value)}</span>
//         </li>
//       ))}
//     </ul>
//   );
// }

// function MetricsPanel({ metrics }) {
//   const pct = (v) => `${(v * 100).toFixed(2)}%`;
//   const cm = metrics.confusion_matrix;
//   return (
//     <>
//       <div className="metric-grid">
//         {[['Accuracy', metrics.accuracy], ['Precision', metrics.precision], ['Recall', metrics.recall], ['F1 score', metrics.f1]].map(
//           ([label, v]) => (
//             <div className="metric" key={label}>
//               <span className="metric-label">{label}</span>
//               <strong className="metric-value">{pct(v)}</strong>
//             </div>
//           )
//         )}
//       </div>
//       <div className="cm" role="group" aria-label="Confusion matrix">
//         <span />
//         <span className="cm-head">Predicted normal</span>
//         <span className="cm-head">Predicted attack</span>
//         <span className="cm-head">Actual normal</span>
//         <span className="cm-cell cm-cell--ok">{num(cm.tn)}<small>true negatives</small></span>
//         <span className="cm-cell cm-cell--bad">{num(cm.fp)}<small>false alarms</small></span>
//         <span className="cm-head">Actual attack</span>
//         <span className="cm-cell cm-cell--bad">{num(cm.fn)}<small>missed attacks</small></span>
//         <span className="cm-cell cm-cell--ok">{num(cm.tp)}<small>true positives</small></span>
//       </div>
//       <p className="note">
//         Calculated on {num(metrics.labelled_records)} rows using the &quot;{metrics.label_column}&quot; column.
//         Values other than 0, normal or benign count as attacks.
//       </p>
//     </>
//   );
// }

// function CompareTable({ data }) {
//   const ag = data.agreement;
//   const hasF1 = data.models.some((m) => m.metrics);
//   return (
//     <>
//       <div className="run-info">
//         <span className="tag">{DATASET_SHORT[data.dataset] || data.dataset}</span>
//         <span className="tag">{data.file}</span>
//         <span className="tag">{num(data.total_records)} records</span>
//       </div>
//       {ag && (
//         <div className="agree">
//           <div className="agree-bar" role="img" aria-label="How many records the models agree on">
//             <span className="agree-seg agree-seg--threat" style={{ flexGrow: ag.unanimous_threat }} />
//             <span className="agree-seg agree-seg--split" style={{ flexGrow: ag.split }} />
//             <span className="agree-seg agree-seg--normal" style={{ flexGrow: ag.unanimous_normal }} />
//           </div>
//           <ul className="agree-legend">
//             <li><i className="dot dot--threat" />All {ag.models_compared} flag a threat: {num(ag.unanimous_threat)}</li>
//             <li><i className="dot dot--split" />Models disagree: {num(ag.split)}</li>
//             <li><i className="dot dot--normal" />All see normal: {num(ag.unanimous_normal)}</li>
//           </ul>
//         </div>
//       )}
//       <div className="table-wrap">
//         <table className="data-table">
//           <thead>
//             <tr>
//               <th>Model</th>
//               <th className="is-num">Threats</th>
//               <th className="is-num">Threat rate</th>
//               <th className="is-num">Time</th>
//               {hasF1 && <th className="is-num">F1 score</th>}
//               <th className="is-num">Agrees with majority</th>
//             </tr>
//           </thead>
//           <tbody>
//             {data.models.map((m) =>
//               m.status === 'ok' ? (
//                 <tr key={m.model}>
//                   <td>{MODEL_SHORT[m.model] || m.model}</td>
//                   <td className="is-num">{num(m.threats)}</td>
//                   <td className="is-num">{m.threat_rate}%</td>
//                   <td className="is-num">{m.seconds}s</td>
//                   {hasF1 && <td className="is-num">{m.metrics ? `${(m.metrics.f1 * 100).toFixed(2)}%` : '-'}</td>}
//                   <td className="is-num">{m.agrees_with_majority != null ? `${m.agrees_with_majority}%` : '-'}</td>
//                 </tr>
//               ) : (
//                 <tr key={m.model}>
//                   <td>{MODEL_SHORT[m.model] || m.model}</td>
//                   <td className="is-error" colSpan={hasF1 ? 5 : 4}>Could not run: {m.detail}</td>
//                 </tr>
//               )
//             )}
//           </tbody>
//         </table>
//       </div>
//     </>
//   );
// }

// function HistoryTable({ history }) {
//   return (
//     <div className="table-wrap">
//       <table className="data-table">
//         <thead>
//           <tr>
//             <th>Time</th>
//             <th>Dataset</th>
//             <th>Model</th>
//             <th>File</th>
//             <th className="is-num">Records</th>
//             <th className="is-num">Threats</th>
//             <th className="is-num">Rate</th>
//           </tr>
//         </thead>
//         <tbody>
//           {history.map((h) => (
//             <tr key={h.id}>
//               <td>{h.at.toLocaleTimeString()}</td>
//               <td>{DATASET_SHORT[h.dataset]}</td>
//               <td>{MODEL_SHORT[h.model]}</td>
//               <td className="cell-file" title={h.fileName}>{h.fileName}</td>
//               <td className="is-num">{num(h.total)}</td>
//               <td className="is-num">{num(h.threats)}</td>
//               <td className="is-num">{h.rate.toFixed(1)}%</td>
//             </tr>
//           ))}
//         </tbody>
//       </table>
//     </div>
//   );
// }

// /* ---------- main app ---------- */
// export default function App() {
//   const [dataset, setDataset] = useState('cicids2017');
//   const [modelType, setModelType] = useState('fcnn');
//   const [file, setFile] = useState(null);
//   const [loading, setLoading] = useState(false);
//   const [uploadPct, setUploadPct] = useState(null);
//   const [result, setResult] = useState(null);
//   const [lastRun, setLastRun] = useState(null);
//   const [error, setError] = useState(null);
//   const [selectedThreat, setSelectedThreat] = useState(null);
//   const [searchTerm, setSearchTerm] = useState('');
//   const [toast, setToast] = useState(null);
//   const [engine, setEngine] = useState('checking');
//   const [tab, setTab] = useState('feed');
//   const [sortKey, setSortKey] = useState('@score');
//   const [sortDir, setSortDir] = useState('desc');
//   const [page, setPage] = useState(1);
//   const [pageSize, setPageSize] = useState(25);
//   const [visibleCols, setVisibleCols] = useState(null);
//   const [showColMenu, setShowColMenu] = useState(false);
//   const [catCol, setCatCol] = useState(null);
//   const [compareResult, setCompareResult] = useState(null);
//   const [comparing, setComparing] = useState(false);
//   const [compareError, setCompareError] = useState(null);
//   const [history, setHistory] = useState([]);
//   const [sevFilter, setSevFilter] = useState('all');
//   const [schemaCheck, setSchemaCheck] = useState(null);

//   const notify = (msg) => {
//     setToast(msg);
//     setTimeout(() => setToast(null), 3500);
//   };

//   // Real backend status. The long timeout covers free-tier cold starts (30-60 s).
//   const checkEngine = useCallback(() => {
//     setEngine('checking');
//     axios
//       .get(`${API_URL}/health`, { timeout: 70000 })
//       .then(() => setEngine('online'))
//       .catch((err) => setEngine(err.response ? 'online' : 'offline'));
//   }, []);

//   useEffect(() => {
//     checkEngine();
//   }, [checkEngine]);

//   // Escape closes the inspector and the column menu
//   useEffect(() => {
//     if (!selectedThreat && !showColMenu) return undefined;
//     const onKey = (e) => {
//       if (e.key === 'Escape') {
//         setSelectedThreat(null);
//         setShowColMenu(false);
//       }
//     };
//     window.addEventListener('keydown', onKey);
//     return () => window.removeEventListener('keydown', onKey);
//   }, [selectedThreat, showColMenu]);

//   // Compare the CSV header with the columns the chosen dataset's model needs
//   useEffect(() => {
//     if (!file) {
//       setSchemaCheck(null);
//       return undefined;
//     }
//     let cancelled = false;
//     (async () => {
//       try {
//         const [{ data }, header] = await Promise.all([
//           axios.get(`${API_URL}/schema/${dataset}`, { timeout: 90000 }),
//           readCsvHeader(file),
//         ]);
//         if (cancelled) return;
//         const have = new Set(header);
//         setSchemaCheck({
//           dataset,
//           required: data.required_columns.length,
//           missing: data.required_columns.filter((c) => !have.has(c)),
//         });
//       } catch {
//         if (!cancelled) setSchemaCheck(null); // older backend or unreadable file: skip the check
//       }
//     })();
//     return () => {
//       cancelled = true;
//     };
//   }, [file, dataset]);

//   const handleFile = (e) => {
//     const f = e.target.files[0];
//     if (!f) return;
//     if (!f.name.toLowerCase().endsWith('.csv')) {
//       setError('Only .csv files are supported. Export your security logs as CSV and try again.');
//       return;
//     }
//     if (f.size > MAX_UPLOAD_MB * 1024 * 1024) {
//       setError(`This file is ${formatBytes(f.size)}. The upload limit is ${MAX_UPLOAD_MB} MB.`);
//       return;
//     }
//     setError(null);
//     setFile(f);
//     setCompareResult(null);
//     setCompareError(null);
//   };

//   const handleScan = async (e) => {
//     e.preventDefault();
//     if (!file) {
//       setError('Please upload a valid security log CSV file.');
//       return;
//     }

//     setLoading(true);
//     setError(null);
//     setResult(null);
//     setSelectedThreat(null);
//     setUploadPct(0);

//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('model_type', modelType);
//     formData.append('file', file);

//     try {
//       const response = await axios.post(`${API_URL}/predict`, formData, {
//         headers: { 'Content-Type': 'multipart/form-data' },
//         timeout: 600000,
//         onUploadProgress: (ev) => {
//           if (ev.total) setUploadPct(Math.round((ev.loaded / ev.total) * 100));
//         },
//       });
//       const data = response.data;
//       const hasScores = Array.isArray(data.threat_meta) && data.threat_meta.length > 0;

//       setResult(data);
//       setSearchTerm('');
//       setSevFilter('all');
//       setPage(1);
//       setVisibleCols(null);
//       setCatCol(null);
//       setSortKey(hasScores ? '@score' : '@row');
//       setSortDir(hasScores ? 'desc' : 'asc');
//       setLastRun({ dataset, model: modelType, fileName: file.name });
//       setHistory((h) =>
//         [
//           {
//             id: Date.now(),
//             at: new Date(),
//             dataset,
//             model: modelType,
//             fileName: file.name,
//             total: data.summary.total_records,
//             threats: data.summary.detected_threats,
//             rate: data.summary.total_records > 0
//               ? (data.summary.detected_threats / data.summary.total_records) * 100
//               : 0,
//           },
//           ...h,
//         ].slice(0, 10)
//       );
//       setEngine('online');
//       notify('Threat telemetry scan completed successfully.');
//     } catch (err) {
//       setError(errorMessage(err));
//       if (!err.response) setEngine('offline');
//     } finally {
//       setLoading(false);
//       setUploadPct(null);
//     }
//   };

//   const handleCompare = async () => {
//     if (!file) {
//       setCompareError('Upload a CSV log first, then run the comparison.');
//       return;
//     }
//     setComparing(true);
//     setCompareError(null);

//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('file', file);

//     try {
//       const response = await axios.post(`${API_URL}/compare`, formData, {
//         headers: { 'Content-Type': 'multipart/form-data' },
//         timeout: 1200000,
//       });
//       setCompareResult({ ...response.data, file: file.name });
//       notify('Model comparison completed.');
//     } catch (err) {
//       setCompareError(errorMessage(err));
//     } finally {
//       setComparing(false);
//     }
//   };

//   /* ----- derived data ----- */
//   const threats = useMemo(() => {
//     if (!result || !result.threat_details) return [];
//     const meta = result.threat_meta || [];
//     return result.threat_details.map((data, id) => ({ id, data, meta: meta[id] || null }));
//   }, [result]);

//   const hasMeta = threats.length > 0 && threats[0].meta !== null;
//   const allCols = useMemo(() => (threats.length ? Object.keys(threats[0].data) : []), [threats]);
//   const defaultCols = useMemo(
//     () => allCols.filter((c) => c !== 'predicted_status').slice(0, 3),
//     [allCols]
//   );
//   const shownCols = visibleCols ? allCols.filter((c) => visibleCols.includes(c)) : defaultCols;

//   const filteredThreats = useMemo(() => {
//     const q = searchTerm.trim().toLowerCase();
//     return threats.filter((t) => {
//       if (sevFilter !== 'all' && t.meta?.severity !== sevFilter) return false;
//       if (!q) return true;
//       return (
//         Object.values(t.data).some((val) => String(val).toLowerCase().includes(q)) ||
//         Boolean(t.meta && t.meta.severity.includes(q))
//       );
//     });
//   }, [threats, searchTerm, sevFilter]);

//   const sortedThreats = useMemo(() => {
//     const dir = sortDir === 'asc' ? 1 : -1;
//     return [...filteredThreats].sort((a, b) => {
//       let r;
//       if (sortKey === '@row') r = a.id - b.id;
//       else if (sortKey === '@score') r = compareValues(a.meta?.score, b.meta?.score);
//       else if (sortKey === '@severity') {
//         r = (SEV_RANK[a.meta?.severity] || 0) - (SEV_RANK[b.meta?.severity] || 0)
//           || compareValues(a.meta?.score, b.meta?.score);
//       } else r = compareValues(a.data[sortKey], b.data[sortKey]);
//       return r * dir;
//     });
//   }, [filteredThreats, sortKey, sortDir]);

//   const pageCount = Math.max(1, Math.ceil(sortedThreats.length / pageSize));
//   const safePage = Math.min(page, pageCount);
//   const pageRows = sortedThreats.slice((safePage - 1) * pageSize, safePage * pageSize);
//   const rangeStart = sortedThreats.length ? (safePage - 1) * pageSize + 1 : 0;
//   const rangeEnd = Math.min(safePage * pageSize, sortedThreats.length);

//   const threatRate = useMemo(() => {
//     if (!result || !result.summary) return 0;
//     const total = Number(result.summary.total_records);
//     const flagged = Number(result.summary.detected_threats);
//     return total > 0 ? Math.min(100, (flagged / total) * 100) : 0;
//   }, [result]);

//   const analytics = useMemo(() => {
//     if (!threats.length) return null;
//     const sev = { high: 0, medium: 0, low: 0 };
//     threats.forEach((t) => {
//       if (t.meta && t.meta.severity in sev) sev[t.meta.severity] += 1;
//     });
//     return {
//       sev,
//       hasSev: sev.high + sev.medium + sev.low > 0,
//       catCols: findCategoricalCols(threats, allCols),
//       timeline: buildTimeline(threats, allCols),
//     };
//   }, [threats, allCols]);

//   const truncated = Boolean(result?.summary?.threats_truncated);
//   const sevTotals = result?.summary?.severity_counts || (analytics ? analytics.sev : null);
//   const catCols = analytics ? analytics.catCols : [];
//   const activeCat =
//     catCol && catCols.includes(catCol)
//       ? catCol
//       : catCols.find((c) => /attack|cat|proto|service|label|port|\bip\b|addr/i.test(c)) || catCols[0] || null;
//   const topList = useMemo(() => (activeCat ? topCounts(threats, activeCat) : []), [threats, activeCat]);

//   /* ----- handlers ----- */
//   const onSort = (key) => {
//     setPage(1);
//     if (key === sortKey) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
//     else {
//       setSortKey(key);
//       setSortDir(key === '@score' || key === '@severity' ? 'desc' : 'asc');
//     }
//   };

//   const toggleCol = (c) =>
//     setVisibleCols((cur) => {
//       const base = cur || defaultCols;
//       return base.includes(c) ? base.filter((x) => x !== c) : [...base, c];
//     });

//   const exportRows = () =>
//     sortedThreats.map(({ id, data, meta }) => ({
//       row: id + 1,
//       ...(meta ? { severity: meta.severity, threat_score: meta.score } : {}),
//       ...data,
//     }));

//   const exportName = () => {
//     const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, '');
//     const run = lastRun || { dataset, model: modelType };
//     return `ai-siem-threats-${run.dataset}-${run.model}-${stamp}`;
//   };

//   const exportCsv = () => {
//     const rows = exportRows();
//     if (!rows.length) return;
//     const cols = Object.keys(rows[0]);
//     const text = [cols.map(csvCell).join(','), ...rows.map((r) => cols.map((c) => csvCell(r[c])).join(','))].join('\n');
//     downloadText(`${exportName()}.csv`, text, 'text/csv;charset=utf-8');
//     notify(`Exported ${num(rows.length)} threats as CSV.`);
//   };

//   const exportJson = () => {
//     const rows = exportRows();
//     if (!rows.length) return;
//     downloadText(`${exportName()}.json`, JSON.stringify(rows, null, 2), 'application/json');
//     notify(`Exported ${num(rows.length)} threats as JSON.`);
//   };

//   const handleRowKey = (e, threat) => {
//     if (e.key === 'Enter' || e.key === ' ') {
//       e.preventDefault();
//       setSelectedThreat(threat);
//     }
//   };

//   const busy = loading || comparing;
//   const engineText = {
//     checking: 'Waking up engine...',
//     online: 'Detection engine online',
//     offline: 'Backend offline',
//   }[engine];
//   const sortProps = { sortKey, sortDir, onSort };

//   return (
//     <div className="siem">
//       {/* TOAST */}
//       {toast && (
//         <div className="toast" role="status" aria-live="polite">
//           <span className="toast-dot" />
//           <span>
//             <strong>AI-SIEM:</strong> {toast}
//           </span>
//         </div>
//       )}

//       {/* HEADER */}
//       <header className="siem-header">
//         <div className="brand">
//           <svg className="brand-logo" viewBox="0 0 32 32" aria-hidden="true">
//             <path d="M16 3l11 4v8c0 7-4.6 12.3-11 14C9.6 27.3 5 22 5 15V7z" />
//             <path d="M11 16l3.5 3.5L21 12.5" />
//           </svg>
//           <div>
//             <h1 className="brand-title">AI-SIEM</h1>
//             <p className="brand-tagline">
//               AI-driven Security Information and Event Management for intrusion detection
//             </p>
//           </div>
//         </div>
//         <div className={`engine-status ${busy ? 'is-busy' : `is-${engine}`}`}>
//           <span className="engine-dot" />
//           <span>{busy ? 'Analyzing logs' : engineText}</span>
//           {!busy && engine === 'offline' && (
//             <button type="button" className="link-btn" onClick={checkEngine}>Retry</button>
//           )}
//         </div>
//       </header>

//       <main className="layout">
//         {/* LEFT: SCAN CONTROLS */}
//         <section className="panel controls" aria-labelledby="controls-title">
//           <div className="panel-head">
//             <h2 className="panel-title" id="controls-title">Scan setup</h2>
//             <span className="tag">v3.0</span>
//           </div>

//           <form onSubmit={handleScan} className="scan-form">
//             <div>
//               <label className="field-label" htmlFor="dataset">Target dataset</label>
//               <select id="dataset" className="field-input" value={dataset} onChange={(e) => setDataset(e.target.value)}>
//                 {DATASETS.map((d) => (
//                   <option key={d.value} value={d.value}>{d.label}</option>
//                 ))}
//               </select>
//             </div>

//             <div>
//               <label className="field-label" htmlFor="model">Detection model</label>
//               <select id="model" className="field-input" value={modelType} onChange={(e) => setModelType(e.target.value)}>
//                 {MODELS.map((m) => (
//                   <option key={m.value} value={m.value}>{m.label}</option>
//                 ))}
//               </select>
//             </div>

//             <div>
//               <label className="field-label" htmlFor="logs">Security logs (CSV)</label>
//               <div className={`dropzone ${file ? 'has-file' : ''}`}>
//                 <input id="logs" type="file" accept=".csv,text/csv,application/vnd.ms-excel" className="dropzone-input" onChange={handleFile} />
//                 <svg className="dropzone-icon" viewBox="0 0 24 24" aria-hidden="true">
//                   <path d="M12 16V4M7 9l5-5 5 5M4 16v3a1 1 0 001 1h14a1 1 0 001-1v-3" />
//                 </svg>
//                 {file ? (
//                   <>
//                     <span className="dropzone-file">{file.name}</span>
//                     <span className="dropzone-meta">{formatBytes(file.size)}</span>
//                   </>
//                 ) : (
//                   <span>
//                     Drag a CSV log here or <span className="dropzone-link">browse</span>
//                     <span className="dropzone-meta">CSV only, up to {MAX_UPLOAD_MB} MB</span>
//                   </span>
//                 )}
//               </div>
//               {schemaCheck && schemaCheck.dataset === dataset && schemaCheck.missing.length > 0 && (
//                 <div className="alert-warn" role="alert">
//                   <strong>Columns missing.</strong> This file lacks {schemaCheck.missing.length} of the{' '}
//                   {schemaCheck.required} columns the {DATASET_SHORT[dataset]} model needs, such as{' '}
//                   {schemaCheck.missing.slice(0, 3).map((c) => `"${c}"`).join(', ')}. Check the dataset
//                   selection or the file before scanning.
//                 </div>
//               )}
//               {schemaCheck && schemaCheck.dataset === dataset && schemaCheck.missing.length === 0 && (
//                 <p className="field-ok">All {schemaCheck.required} required columns found.</p>
//               )}
//             </div>

//             <button type="submit" disabled={loading} className="scan-btn">
//               {loading && <span className="spinner" aria-hidden="true" />}
//               {loading ? 'Analyzing logs...' : 'Run threat scan'}
//             </button>
//           </form>

//           {loading && (
//             <div className="progress" aria-live="polite">
//               <div className="progress-track">
//                 <span
//                   className={`progress-fill ${uploadPct === 100 ? 'is-indeterminate' : ''}`}
//                   style={uploadPct === 100 ? undefined : { width: `${uploadPct || 0}%` }}
//                 />
//               </div>
//               <div className="progress-label">
//                 <span>{uploadPct === 100 ? 'Model is analyzing the logs' : 'Uploading logs'}</span>
//                 {uploadPct !== 100 && <span>{uploadPct || 0}%</span>}
//               </div>
//             </div>
//           )}

//           {error && (
//             <div className="alert-error" role="alert">
//               <strong>Error:</strong> {error}
//             </div>
//           )}

//           <div className="panel-foot">
//             <span>Endpoint</span>
//             <span>{API_HOST}</span>
//           </div>
//         </section>

//         {/* RIGHT: SUMMARY + TABS */}
//         <div className="results">
//           {result && (
//             <>
//               <div className="stats">
//                 <div className="stat">
//                   <div>
//                     <p className="stat-label">Total packets</p>
//                     <p className="stat-value">{num(result.summary.total_records)}</p>
//                   </div>
//                 </div>
//                 <div className="stat stat--green">
//                   <div>
//                     <p className="stat-label">Normal traffic</p>
//                     <p className="stat-value">{num(result.summary.normal_traffic)}</p>
//                   </div>
//                 </div>
//                 <div className="stat stat--magenta">
//                   <div>
//                     <p className="stat-label">Threats flagged</p>
//                     <p className="stat-value">{num(result.summary.detected_threats)}</p>
//                   </div>
//                   <div
//                     className="ring"
//                     style={{ '--pct': threatRate }}
//                     role="img"
//                     aria-label={`${threatRate.toFixed(1)} percent of records flagged`}
//                   >
//                     <span className="ring-text">{threatRate.toFixed(1)}%</span>
//                   </div>
//                 </div>
//                 {result.summary.elapsed_seconds != null && (
//                   <div className="stat stat--amber">
//                     <div>
//                       <p className="stat-label">Scan time</p>
//                       <p className="stat-value">{result.summary.elapsed_seconds}s</p>
//                     </div>
//                   </div>
//                 )}
//               </div>
//               {lastRun && (
//                 <div className="run-info">
//                   <span className="tag">{DATASET_SHORT[lastRun.dataset]}</span>
//                   <span className="tag">{MODEL_SHORT[lastRun.model]}</span>
//                   <span className="tag">{lastRun.fileName}</span>
//                 </div>
//               )}
//             </>
//           )}

//           <section className={`panel feed ${loading ? 'is-scanning' : ''}`}>
//             <div className="tabs" role="tablist" aria-label="Dashboard views">
//               {TABS.map(([key, label]) => (
//                 <button
//                   key={key}
//                   type="button"
//                   role="tab"
//                   id={`tab-${key}`}
//                   aria-selected={tab === key}
//                   aria-controls={`panel-${key}`}
//                   className="tab"
//                   onClick={() => setTab(key)}
//                 >
//                   {label}
//                 </button>
//               ))}
//             </div>

//             {/* ---------- THREAT FEED ---------- */}
//             {tab === 'feed' && (
//               <div role="tabpanel" id="panel-feed" aria-labelledby="tab-feed">
//                 {!result ? (
//                   <div className="empty">
//                     <strong>{loading ? 'Analyzing your logs...' : 'No scan yet'}</strong>
//                     <span>
//                       {loading
//                         ? 'Detected threats will appear here as soon as the scan finishes.'
//                         : 'Choose a dataset and model, upload a CSV log, then run the threat scan.'}
//                     </span>
//                   </div>
//                 ) : threats.length === 0 ? (
//                   <div className="empty empty--safe">
//                     <strong>No threats detected</strong>
//                     <span>Zero malicious anomalies were found in this batch.</span>
//                   </div>
//                 ) : (
//                   <>
//                     {truncated && (
//                       <div className="banner" role="note">
//                         Showing the {num(result.summary.threats_returned)} highest-scoring threats out of{' '}
//                         {num(result.summary.detected_threats)}. Totals and severity counts cover all of them;
//                         exports include only the rows shown.
//                       </div>
//                     )}
//                     <div className="toolbar">
//                       <div className="toolbar-actions">
//                         <span className="tag tag-hot">{num(sortedThreats.length)} flagged</span>
//                         <input
//                           type="text"
//                           className="search-input"
//                           placeholder="Filter threats..."
//                           aria-label="Filter threats"
//                           value={searchTerm}
//                           onChange={(e) => {
//                             setSearchTerm(e.target.value);
//                             setPage(1);
//                           }}
//                         />
//                         {hasMeta && analytics && (
//                           <div className="seg-group" role="group" aria-label="Filter by severity">
//                             {['all', 'high', 'medium', 'low'].map((level) => (
//                               <button
//                                 key={level}
//                                 type="button"
//                                 className={`seg seg--${level} ${sevFilter === level ? 'is-active' : ''}`}
//                                 aria-pressed={sevFilter === level}
//                                 onClick={() => {
//                                   setSevFilter(level);
//                                   setPage(1);
//                                 }}
//                               >
//                                 {level === 'all' ? 'All' : level}
//                                 <span className="seg-count">
//                                   {level === 'all' ? num(threats.length) : num(analytics.sev[level])}
//                                 </span>
//                               </button>
//                             ))}
//                           </div>
//                         )}
//                       </div>
//                       <div className="toolbar-actions">
//                         <div className="menu-wrap">
//                           <button
//                             type="button"
//                             className="btn-ghost"
//                             aria-expanded={showColMenu}
//                             onClick={() => setShowColMenu((s) => !s)}
//                           >
//                             Columns ({shownCols.length})
//                           </button>
//                           {showColMenu && (
//                             <>
//                               <div className="menu-scrim" onClick={() => setShowColMenu(false)} />
//                               <div className="menu" role="group" aria-label="Choose columns">
//                                 {allCols.map((c) => (
//                                   <label key={c} className="menu-item">
//                                     <input type="checkbox" checked={shownCols.includes(c)} onChange={() => toggleCol(c)} />
//                                     <span>{c}</span>
//                                   </label>
//                                 ))}
//                               </div>
//                             </>
//                           )}
//                         </div>
//                         <button type="button" className="btn-ghost" onClick={exportCsv}>Export CSV</button>
//                         <button type="button" className="btn-ghost" onClick={exportJson}>Export JSON</button>
//                       </div>
//                     </div>

//                     {sortedThreats.length === 0 ? (
//                       <div className="empty">
//                         <strong>No matches</strong>
//                         <span>No threats match your filter. Try a different keyword.</span>
//                       </div>
//                     ) : (
//                       <>
//                         <div className="feed-scroll">
//                           <table className="threat-table">
//                             <thead>
//                               <tr>
//                                 <SortHeader k="@row" label="Row" {...sortProps} />
//                                 {hasMeta ? <SortHeader k="@severity" label="Severity" {...sortProps} /> : <th>Status</th>}
//                                 {hasMeta && <SortHeader k="@score" label="Score" {...sortProps} />}
//                                 {shownCols.map((c) => (
//                                   <SortHeader key={c} k={c} label={c} {...sortProps} />
//                                 ))}
//                                 <th className="col-action">Action</th>
//                               </tr>
//                             </thead>
//                             <tbody>
//                               {pageRows.map((t) => (
//                                 <tr
//                                   key={t.id}
//                                   className="threat-row"
//                                   tabIndex={0}
//                                   onClick={() => setSelectedThreat(t)}
//                                   onKeyDown={(e) => handleRowKey(e, t)}
//                                 >
//                                   <td className="col-index">#{t.id + 1}</td>
//                                   <td><SeverityBadge severity={t.meta?.severity} /></td>
//                                   {hasMeta && (
//                                     <td className="col-score">
//                                       <span className="score">
//                                         <span className="score-bar"><i style={{ width: `${Math.round(t.meta.score * 100)}%` }} /></span>
//                                         {t.meta.score.toFixed(3)}
//                                       </span>
//                                     </td>
//                                   )}
//                                   {shownCols.map((c) => (
//                                     <td key={c} className="col-attr" data-label={c} title={`${c}: ${t.data[c]}`}>
//                                       {t.data[c] === null ? 'null' : String(t.data[c])}
//                                     </td>
//                                   ))}
//                                   <td className="col-action">
//                                     <button
//                                       type="button"
//                                       className="btn-ghost"
//                                       onClick={(e) => {
//                                         e.stopPropagation();
//                                         setSelectedThreat(t);
//                                       }}
//                                     >
//                                       Inspect
//                                     </button>
//                                   </td>
//                                 </tr>
//                               ))}
//                             </tbody>
//                           </table>
//                         </div>

//                         <div className="pager">
//                           <span>
//                             {num(rangeStart)}-{num(rangeEnd)} of {num(sortedThreats.length)}
//                           </span>
//                           <div className="pager-controls">
//                             <label htmlFor="page-size">Rows per page</label>
//                             <select
//                               id="page-size"
//                               className="field-input select-sm"
//                               value={pageSize}
//                               onChange={(e) => {
//                                 setPageSize(Number(e.target.value));
//                                 setPage(1);
//                               }}
//                             >
//                               {PAGE_SIZES.map((s) => (
//                                 <option key={s} value={s}>{s}</option>
//                               ))}
//                             </select>
//                             <button type="button" className="btn-ghost" disabled={safePage <= 1} onClick={() => setPage(safePage - 1)}>
//                               Previous
//                             </button>
//                             <span>Page {safePage} of {pageCount}</span>
//                             <button type="button" className="btn-ghost" disabled={safePage >= pageCount} onClick={() => setPage(safePage + 1)}>
//                               Next
//                             </button>
//                           </div>
//                         </div>
//                       </>
//                     )}
//                   </>
//                 )}
//               </div>
//             )}

//             {/* ---------- ANALYTICS ---------- */}
//             {tab === 'analytics' && (
//               <div role="tabpanel" id="panel-analytics" aria-labelledby="tab-analytics">
//                 {!result ? (
//                   <div className="empty">
//                     <strong>No data to chart</strong>
//                     <span>Run a threat scan to see charts and evaluation metrics.</span>
//                   </div>
//                 ) : (
//                   <div className="analytics">
//                     {truncated && (
//                       <div className="banner card--wide" role="note">
//                         Severity totals and the donut cover all {num(result.summary.detected_threats)} threats.
//                         The value and time charts use the {num(result.summary.threats_returned)} highest-scoring ones.
//                       </div>
//                     )}
//                     <div className="card">
//                       <h3 className="card-title">Normal vs threat traffic</h3>
//                       <div className="donut-wrap">
//                         <div className="donut" style={{ '--p': threatRate }} role="img" aria-label={`${threatRate.toFixed(1)} percent flagged`}>
//                           <div className="donut-center">
//                             <strong>{threatRate.toFixed(1)}%</strong>
//                             <span>flagged</span>
//                           </div>
//                         </div>
//                         <ul className="legend">
//                           <li><i className="dot dot--threat" />Threats: {num(result.summary.detected_threats)}</li>
//                           <li><i className="dot dot--normal" />Normal: {num(result.summary.normal_traffic)}</li>
//                         </ul>
//                       </div>
//                     </div>

//                     {analytics && analytics.hasSev && sevTotals && (
//                       <div className="card">
//                         <h3 className="card-title">Threats by severity</h3>
//                         <BarList
//                           items={[
//                             { label: 'High', value: sevTotals.high, color: 'var(--red)' },
//                             { label: 'Medium', value: sevTotals.medium, color: 'var(--amber)' },
//                             { label: 'Low', value: sevTotals.low, color: 'var(--cyan)' },
//                           ]}
//                         />
//                       </div>
//                     )}

//                     {catCols.length > 0 && (
//                       <div className="card">
//                         <div className="card-head">
//                           <h3 className="card-title">Most common values</h3>
//                           <select
//                             className="field-input select-sm"
//                             aria-label="Column to summarize"
//                             value={activeCat || ''}
//                             onChange={(e) => setCatCol(e.target.value)}
//                           >
//                             {catCols.map((c) => (
//                               <option key={c} value={c}>{c}</option>
//                             ))}
//                           </select>
//                         </div>
//                         <BarList items={topList} />
//                       </div>
//                     )}

//                     {analytics && analytics.timeline && (
//                       <div className="card card--wide">
//                         <h3 className="card-title">Threats over time ({analytics.timeline.col})</h3>
//                         <div className="timeline" role="img" aria-label="Threat count over time">
//                           {analytics.timeline.counts.map((c, i) => (
//                             <span
//                               key={i}
//                               title={`${c} threats`}
//                               style={{ height: `${(c / Math.max(1, ...analytics.timeline.counts)) * 100}%` }}
//                             />
//                           ))}
//                         </div>
//                         <div className="timeline-axis">
//                           <span>{new Date(analytics.timeline.min).toLocaleString()}</span>
//                           <span>{new Date(analytics.timeline.max).toLocaleString()}</span>
//                         </div>
//                       </div>
//                     )}

//                     <div className="card card--wide">
//                       <h3 className="card-title">Detection accuracy</h3>
//                       {result.metrics ? (
//                         <MetricsPanel metrics={result.metrics} />
//                       ) : (
//                         <p className="note">
//                           Add a &quot;label&quot; column to your CSV to see accuracy, precision, recall, F1 and a
//                           confusion matrix for this scan.
//                         </p>
//                       )}
//                     </div>
//                   </div>
//                 )}
//               </div>
//             )}

//             {/* ---------- MODEL COMPARISON ---------- */}
//             {tab === 'compare' && (
//               <div role="tabpanel" id="panel-compare" aria-labelledby="tab-compare">
//                 <div className="toolbar">
//                   <p className="note note--flush">
//                     Runs your uploaded CSV through all eight models on {DATASET_SHORT[dataset]}.
//                     Large files can take a few minutes.
//                   </p>
//                   <button type="button" className="scan-btn scan-btn--inline" disabled={comparing || loading} onClick={handleCompare}>
//                     {comparing && <span className="spinner" aria-hidden="true" />}
//                     {comparing ? 'Comparing models...' : 'Compare all models'}
//                   </button>
//                 </div>
//                 {compareError && (
//                   <div className="alert-error" role="alert">
//                     <strong>Error:</strong> {compareError}
//                   </div>
//                 )}
//                 {compareResult ? (
//                   <CompareTable data={compareResult} />
//                 ) : (
//                   !compareError && (
//                     <div className="empty">
//                       <strong>{comparing ? 'Running every model...' : 'No comparison yet'}</strong>
//                       <span>
//                         {comparing
//                           ? 'Results appear here when all models have finished.'
//                           : 'Upload a CSV, choose a dataset, then compare all models to see where they agree.'}
//                       </span>
//                     </div>
//                   )
//                 )}
//               </div>
//             )}

//             {/* ---------- HISTORY ---------- */}
//             {tab === 'history' && (
//               <div role="tabpanel" id="panel-history" aria-labelledby="tab-history">
//                 {history.length === 0 ? (
//                   <div className="empty">
//                     <strong>No scans yet</strong>
//                     <span>Your last 10 scans from this session will be listed here for comparison.</span>
//                   </div>
//                 ) : (
//                   <>
//                     <div className="toolbar">
//                       <p className="note note--flush">Scan summaries from this session. Results are not stored.</p>
//                       <button type="button" className="btn-ghost" onClick={() => setHistory([])}>Clear history</button>
//                     </div>
//                     <HistoryTable history={history} />
//                   </>
//                 )}
//               </div>
//             )}
//           </section>
//         </div>
//       </main>

//       {/* INSPECT MODAL */}
//       {selectedThreat && (
//         <div className="modal-backdrop" onClick={() => setSelectedThreat(null)}>
//           <div
//             className="modal"
//             role="dialog"
//             aria-modal="true"
//             aria-labelledby="inspector-title"
//             onClick={(e) => e.stopPropagation()}
//           >
//             <div className="modal-head">
//               <h3 className="panel-title" id="inspector-title">Packet telemetry inspector</h3>
//               <button type="button" className="modal-close" aria-label="Close inspector" onClick={() => setSelectedThreat(null)}>
//                 &times;
//               </button>
//             </div>

//             <div className="modal-body">
//               {selectedThreat.meta && (
//                 <>
//                   <div className="inspect-summary">
//                     <SeverityBadge severity={selectedThreat.meta.severity} />
//                     <span>Threat score <strong>{selectedThreat.meta.score.toFixed(3)}</strong></span>
//                     <span>Similarity to normal traffic <strong>{selectedThreat.meta.similarity_to_normal.toFixed(3)}</strong></span>
//                     <span>CSV row <strong>{num(selectedThreat.meta.row)}</strong></span>
//                   </div>
//                   {selectedThreat.meta.unusual_events.length > 0 && (
//                     <div className="inspect-events">
//                       <h4>Most unusual events compared with normal traffic</h4>
//                       <div className="chips">
//                         {selectedThreat.meta.unusual_events.map((ev) => (
//                           <span className="chip" key={ev}>
//                             <span className="chip-val">{ev}</span>
//                           </span>
//                         ))}
//                       </div>
//                       <p>
//                         These event bins show up in this record far more than in the average normal record.
//                         They describe how the record differs from normal traffic, not the model&apos;s internal reasoning.
//                       </p>
//                     </div>
//                   )}
//                 </>
//               )}
//               {Object.entries(selectedThreat.data).map(([key, val]) => (
//                 <div key={key} className="kv-row">
//                   <span className="kv-key">{key}</span>
//                   <span className="kv-val">{val !== null ? String(val) : 'null'}</span>
//                 </div>
//               ))}
//             </div>

//             <div className="modal-foot">
//               <button type="button" className="scan-btn" onClick={() => setSelectedThreat(null)}>
//                 Close inspector
//               </button>
//             </div>
//           </div>
//         </div>
//       )}
//     </div>
//   );
// }



///////V3//////////

// import React, { useState, useMemo, useEffect, useCallback } from 'react';
// import axios from 'axios';
// import './App1.css';

// const API_URL = (import.meta.env.VITE_API_URL || 'http://localhost:8000').replace(/\/+$/, '');
// const API_HOST = API_URL.replace(/^https?:\/\//, '');
// // In a production build, a missing VITE_API_URL silently falls back to localhost
// const API_URL_MISSING = import.meta.env.PROD && !import.meta.env.VITE_API_URL;
// const MAX_UPLOAD_MB = Number(import.meta.env.VITE_MAX_UPLOAD_MB || 30);
// const PAGE_SIZES = [10, 25, 50, 100];
// const SEV_RANK = { high: 3, medium: 2, low: 1 };

// const DATASETS = [
//   { value: 'cicids2017', label: 'CICIDS2017 (Network Flows)' },
//   { value: 'nsl_kdd', label: 'NSL-KDD (Signatures)' },
//   { value: 'unsw_nb15', label: 'UNSW-NB15 (Modern Threats)' },
// ];

// const MODELS = [
//   { value: 'fcnn', label: 'FCNN (Deep Neural Net)' },
//   { value: 'cnn', label: '1D-CNN (Spatial Extraction)' },
//   { value: 'lstm', label: 'LSTM (Temporal Sequence)' },
//   { value: 'random_forest', label: 'Random Forest' },
//   { value: 'decision_tree', label: 'Decision Tree' },
//   { value: 'svm', label: 'Support Vector Machine' },
//   { value: 'knn', label: 'K-Nearest Neighbors' },
//   { value: 'naive_bayes', label: 'Naive Bayes' },
// ];

// const DATASET_SHORT = { cicids2017: 'CICIDS2017', nsl_kdd: 'NSL-KDD', unsw_nb15: 'UNSW-NB15' };
// const MODEL_SHORT = {
//   fcnn: 'FCNN', cnn: '1D-CNN', lstm: 'LSTM', random_forest: 'Random Forest',
//   decision_tree: 'Decision Tree', svm: 'SVM', knn: 'KNN', naive_bayes: 'Naive Bayes',
// };
// const TABS = [
//   ['feed', 'Threat feed'],
//   ['analytics', 'Analytics'],
//   ['compare', 'Model comparison'],
//   ['history', 'Scan history'],
// ];

// /* ---------- helpers ---------- */
// const num = (n) => Number(n ?? 0).toLocaleString();

// const formatBytes = (b) =>
//   b < 1024 * 1024 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1024 / 1024).toFixed(1)} MB`;

// const isNil = (v) => v === null || v === undefined || v === '';

// function compareValues(a, b) {
//   if (isNil(a) || isNil(b)) return isNil(a) === isNil(b) ? 0 : isNil(a) ? -1 : 1;
//   const x = Number(a);
//   const y = Number(b);
//   if (!Number.isNaN(x) && !Number.isNaN(y)) return x - y;
//   return String(a).localeCompare(String(b));
// }

// function csvCell(v) {
//   if (v === null || v === undefined) return '';
//   let s = String(v);
//   // Log text can be attacker-controlled: stop spreadsheets from running it as a formula
//   if (typeof v === 'string' && /^[=+\-@]/.test(v) && Number.isNaN(Number(v))) s = `'${s}`;
//   return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
// }

// function downloadText(filename, text, mime) {
//   const url = URL.createObjectURL(new Blob([text], { type: mime }));
//   const a = document.createElement('a');
//   a.href = url;
//   a.download = filename;
//   document.body.appendChild(a);
//   a.click();
//   a.remove();
//   URL.revokeObjectURL(url);
// }

// function toTimestamp(v) {
//   if (isNil(v)) return NaN;
//   if (typeof v === 'number') return v >= 1e11 ? v : v >= 1e9 ? v * 1000 : NaN; // epoch ms / s
//   return Date.parse(String(v));
// }

// function buildTimeline(threats, cols, bins = 24) {
//   for (const col of cols.filter((c) => /time|date|stamp/i.test(c))) {
//     const stamps = [];
//     for (const t of threats) {
//       const ts = toTimestamp(t.data[col]);
//       if (!Number.isNaN(ts)) stamps.push(ts);
//     }
//     if (stamps.length < 2 || stamps.length < threats.length * 0.8) continue;
//     let min = Infinity;
//     let max = -Infinity;
//     for (const ts of stamps) {
//       if (ts < min) min = ts;
//       if (ts > max) max = ts;
//     }
//     if (min === max) continue;
//     const counts = new Array(bins).fill(0);
//     for (const ts of stamps) {
//       counts[Math.min(bins - 1, Math.floor(((ts - min) / (max - min)) * bins))] += 1;
//     }
//     return { col, min, max, counts };
//   }
//   return null;
// }

// function findCategoricalCols(threats, cols) {
//   const sample = threats.slice(0, 5000);
//   return cols.filter((c) => {
//     if (c === 'predicted_status') return false;
//     const seen = new Set();
//     for (const t of sample) seen.add(String(t.data[c]));
//     if (sample.length > 1 && seen.size < 2) return false; // a constant column says nothing
//     if (sample.length >= 3 && seen.size === sample.length) return false; // looks like an ID
//     return seen.size <= 25 || seen.size <= sample.length * 0.5; // includes repeated ports and IPs
//   });
// }

// function parseCsvLine(line) {
//   const out = [];
//   let cur = '';
//   let quoted = false;
//   for (let i = 0; i < line.length; i += 1) {
//     const ch = line[i];
//     if (quoted) {
//       if (ch === '"') {
//         if (line[i + 1] === '"') {
//           cur += '"';
//           i += 1;
//         } else quoted = false;
//       } else cur += ch;
//     } else if (ch === '"') quoted = true;
//     else if (ch === ',') {
//       out.push(cur);
//       cur = '';
//     } else cur += ch;
//   }
//   out.push(cur);
//   return out;
// }

// async function readCsvHeader(file) {
//   const text = await file.slice(0, 256 * 1024).text();
//   return parseCsvLine(text.replace(/^\uFEFF/, '').split(/\r?\n/)[0]).map((c) => c.trim());
// }

// function errorMessage(err) {
//   const detail = err.response?.data?.detail;
//   if (typeof detail === 'string') return detail;
//   if (err.response?.status === 413) return 'The file is too large for the server.';
//   if (err.response) return 'The server rejected this request. Check the dataset, model and CSV file.';
//   if (err.code === 'ECONNABORTED') return 'The request timed out. The server may be starting up, so try again in a minute.';
//   return `Could not reach the backend at ${API_HOST}. If it is on a free plan it may still be waking up, so wait a minute and retry.`;
// }

// function topCounts(threats, col, n = 8) {
//   const m = new Map();
//   threats.forEach((t) => {
//     const k = String(t.data[col]);
//     m.set(k, (m.get(k) || 0) + 1);
//   });
//   return [...m.entries()]
//     .sort((a, b) => b[1] - a[1])
//     .slice(0, n)
//     .map(([label, value]) => ({ label, value }));
// }

// /* ---------- small presentational pieces ---------- */
// function SeverityBadge({ severity }) {
//   if (!severity) return <span className="badge-threat">Threat detected</span>;
//   return <span className={`sev sev--${severity}`}>{severity}</span>;
// }

// function SortHeader({ k, label, sortKey, sortDir, onSort }) {
//   const active = sortKey === k;
//   return (
//     <th aria-sort={active ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}>
//       <button type="button" className="th-btn" onClick={() => onSort(k)}>
//         <span>{label}</span>
//         <span className="th-arrow" aria-hidden="true">
//           {active ? (sortDir === 'asc' ? '▲' : '▼') : '↕'}
//         </span>
//       </button>
//     </th>
//   );
// }

// function BarList({ items }) {
//   const max = Math.max(1, ...items.map((i) => i.value));
//   return (
//     <ul className="bars">
//       {items.map((i) => (
//         <li key={i.label}>
//           <span className="bar-label" title={i.label}>{i.label}</span>
//           <span className="bar-track">
//             <span
//               className="bar-fill"
//               style={{ width: `${(i.value / max) * 100}%`, ...(i.color ? { '--bar': i.color } : {}) }}
//             />
//           </span>
//           <span className="bar-value">{num(i.value)}</span>
//         </li>
//       ))}
//     </ul>
//   );
// }

// function MetricsPanel({ metrics }) {
//   const pct = (v) => `${(v * 100).toFixed(2)}%`;
//   const cm = metrics.confusion_matrix;
//   return (
//     <>
//       <div className="metric-grid">
//         {[['Accuracy', metrics.accuracy], ['Precision', metrics.precision], ['Recall', metrics.recall], ['F1 score', metrics.f1]].map(
//           ([label, v]) => (
//             <div className="metric" key={label}>
//               <span className="metric-label">{label}</span>
//               <strong className="metric-value">{pct(v)}</strong>
//             </div>
//           )
//         )}
//       </div>
//       <div className="cm" role="group" aria-label="Confusion matrix">
//         <span />
//         <span className="cm-head">Predicted normal</span>
//         <span className="cm-head">Predicted attack</span>
//         <span className="cm-head">Actual normal</span>
//         <span className="cm-cell cm-cell--ok">{num(cm.tn)}<small>true negatives</small></span>
//         <span className="cm-cell cm-cell--bad">{num(cm.fp)}<small>false alarms</small></span>
//         <span className="cm-head">Actual attack</span>
//         <span className="cm-cell cm-cell--bad">{num(cm.fn)}<small>missed attacks</small></span>
//         <span className="cm-cell cm-cell--ok">{num(cm.tp)}<small>true positives</small></span>
//       </div>
//       <p className="note">
//         Calculated on {num(metrics.labelled_records)} rows using the &quot;{metrics.label_column}&quot; column.
//         Values other than 0, normal or benign count as attacks.
//       </p>
//     </>
//   );
// }

// function CompareTable({ data }) {
//   const ag = data.agreement;
//   const hasF1 = data.models.some((m) => m.metrics);
//   return (
//     <>
//       <div className="run-info">
//         <span className="tag">{DATASET_SHORT[data.dataset] || data.dataset}</span>
//         <span className="tag">{data.file}</span>
//         <span className="tag">{num(data.total_records)} records</span>
//       </div>
//       {ag && (
//         <div className="agree">
//           <div className="agree-bar" role="img" aria-label="How many records the models agree on">
//             <span className="agree-seg agree-seg--threat" style={{ flexGrow: ag.unanimous_threat }} />
//             <span className="agree-seg agree-seg--split" style={{ flexGrow: ag.split }} />
//             <span className="agree-seg agree-seg--normal" style={{ flexGrow: ag.unanimous_normal }} />
//           </div>
//           <ul className="agree-legend">
//             <li><i className="dot dot--threat" />All {ag.models_compared} flag a threat: {num(ag.unanimous_threat)}</li>
//             <li><i className="dot dot--split" />Models disagree: {num(ag.split)}</li>
//             <li><i className="dot dot--normal" />All see normal: {num(ag.unanimous_normal)}</li>
//           </ul>
//         </div>
//       )}
//       <div className="table-wrap">
//         <table className="data-table">
//           <thead>
//             <tr>
//               <th>Model</th>
//               <th className="is-num">Threats</th>
//               <th className="is-num">Threat rate</th>
//               <th className="is-num">Time</th>
//               {hasF1 && <th className="is-num">F1 score</th>}
//               <th className="is-num">Agrees with majority</th>
//             </tr>
//           </thead>
//           <tbody>
//             {data.models.map((m) =>
//               m.status === 'ok' ? (
//                 <tr key={m.model}>
//                   <td>{MODEL_SHORT[m.model] || m.model}</td>
//                   <td className="is-num">{num(m.threats)}</td>
//                   <td className="is-num">{m.threat_rate}%</td>
//                   <td className="is-num">{m.seconds}s</td>
//                   {hasF1 && <td className="is-num">{m.metrics ? `${(m.metrics.f1 * 100).toFixed(2)}%` : '-'}</td>}
//                   <td className="is-num">{m.agrees_with_majority != null ? `${m.agrees_with_majority}%` : '-'}</td>
//                 </tr>
//               ) : (
//                 <tr key={m.model}>
//                   <td>{MODEL_SHORT[m.model] || m.model}</td>
//                   <td className="is-error" colSpan={hasF1 ? 5 : 4}>Could not run: {m.detail}</td>
//                 </tr>
//               )
//             )}
//           </tbody>
//         </table>
//       </div>
//     </>
//   );
// }

// function HistoryTable({ history }) {
//   return (
//     <div className="table-wrap">
//       <table className="data-table">
//         <thead>
//           <tr>
//             <th>Time</th>
//             <th>Dataset</th>
//             <th>Model</th>
//             <th>File</th>
//             <th className="is-num">Records</th>
//             <th className="is-num">Threats</th>
//             <th className="is-num">Rate</th>
//           </tr>
//         </thead>
//         <tbody>
//           {history.map((h) => (
//             <tr key={h.id}>
//               <td>{h.at.toLocaleTimeString()}</td>
//               <td>{DATASET_SHORT[h.dataset]}</td>
//               <td>{MODEL_SHORT[h.model]}</td>
//               <td className="cell-file" title={h.fileName}>{h.fileName}</td>
//               <td className="is-num">{num(h.total)}</td>
//               <td className="is-num">{num(h.threats)}</td>
//               <td className="is-num">{h.rate.toFixed(1)}%</td>
//             </tr>
//           ))}
//         </tbody>
//       </table>
//     </div>
//   );
// }

// /* ---------- main app ---------- */
// export default function App() {
//   const [dataset, setDataset] = useState('cicids2017');
//   const [modelType, setModelType] = useState('fcnn');
//   const [file, setFile] = useState(null);
//   const [loading, setLoading] = useState(false);
//   const [uploadPct, setUploadPct] = useState(null);
//   const [result, setResult] = useState(null);
//   const [lastRun, setLastRun] = useState(null);
//   const [error, setError] = useState(null);
//   const [selectedThreat, setSelectedThreat] = useState(null);
//   const [searchTerm, setSearchTerm] = useState('');
//   const [toast, setToast] = useState(null);
//   const [engine, setEngine] = useState('checking');
//   const [tab, setTab] = useState('feed');
//   const [sortKey, setSortKey] = useState('@score');
//   const [sortDir, setSortDir] = useState('desc');
//   const [page, setPage] = useState(1);
//   const [pageSize, setPageSize] = useState(25);
//   const [visibleCols, setVisibleCols] = useState(null);
//   const [showColMenu, setShowColMenu] = useState(false);
//   const [catCol, setCatCol] = useState(null);
//   const [compareResult, setCompareResult] = useState(null);
//   const [comparing, setComparing] = useState(false);
//   const [compareError, setCompareError] = useState(null);
//   const [history, setHistory] = useState([]);
//   const [sevFilter, setSevFilter] = useState('all');
//   const [schemaCheck, setSchemaCheck] = useState(null);
//   const [backendOutdated, setBackendOutdated] = useState(false);

//   const notify = (msg) => {
//     setToast(msg);
//     setTimeout(() => setToast(null), 3500);
//   };

//   // Real backend status. The long timeout covers free-tier cold starts (30-60 s).
//   const checkEngine = useCallback(() => {
//     setEngine('checking');
//     axios
//       .get(`${API_URL}/health`, { timeout: 70000 })
//       .then(() => {
//         setEngine('online');
//         // Only the current backend answers "/" with this service name; older ones return 404
//         axios
//           .get(`${API_URL}/`, { timeout: 15000 })
//           .then((r) => setBackendOutdated(r.data?.service !== 'AI-SIEM API'))
//           .catch(() => setBackendOutdated(true));
//       })
//       .catch((err) => setEngine(err.response ? 'online' : 'offline'));
//   }, []);

//   useEffect(() => {
//     checkEngine();
//   }, [checkEngine]);

//   // Escape closes the inspector and the column menu
//   useEffect(() => {
//     if (!selectedThreat && !showColMenu) return undefined;
//     const onKey = (e) => {
//       if (e.key === 'Escape') {
//         setSelectedThreat(null);
//         setShowColMenu(false);
//       }
//     };
//     window.addEventListener('keydown', onKey);
//     return () => window.removeEventListener('keydown', onKey);
//   }, [selectedThreat, showColMenu]);

//   // Compare the CSV header with the columns the chosen dataset's model needs
//   useEffect(() => {
//     if (!file) {
//       setSchemaCheck(null);
//       return undefined;
//     }
//     let cancelled = false;
//     (async () => {
//       try {
//         const [{ data }, header] = await Promise.all([
//           axios.get(`${API_URL}/schema/${dataset}`, { timeout: 90000 }),
//           readCsvHeader(file),
//         ]);
//         if (cancelled) return;
//         const have = new Set(header);
//         setSchemaCheck({
//           dataset,
//           required: data.required_columns.length,
//           missing: data.required_columns.filter((c) => !have.has(c)),
//         });
//       } catch {
//         if (!cancelled) setSchemaCheck(null); // older backend or unreadable file: skip the check
//       }
//     })();
//     return () => {
//       cancelled = true;
//     };
//   }, [file, dataset]);

//   const handleFile = (e) => {
//     const f = e.target.files[0];
//     if (!f) return;
//     if (!f.name.toLowerCase().endsWith('.csv')) {
//       setError('Only .csv files are supported. Export your security logs as CSV and try again.');
//       return;
//     }
//     if (f.size > MAX_UPLOAD_MB * 1024 * 1024) {
//       setError(`This file is ${formatBytes(f.size)}. The upload limit is ${MAX_UPLOAD_MB} MB.`);
//       return;
//     }
//     setError(null);
//     setFile(f);
//     setCompareResult(null);
//     setCompareError(null);
//   };

//   const handleScan = async (e) => {
//     e.preventDefault();
//     if (!file) {
//       setError('Please upload a valid security log CSV file.');
//       return;
//     }

//     setLoading(true);
//     setError(null);
//     setResult(null);
//     setSelectedThreat(null);
//     setUploadPct(0);

//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('model_type', modelType);
//     formData.append('file', file);

//     try {
//       const response = await axios.post(`${API_URL}/predict`, formData, {
//         headers: { 'Content-Type': 'multipart/form-data' },
//         timeout: 600000,
//         onUploadProgress: (ev) => {
//           if (ev.total) setUploadPct(Math.round((ev.loaded / ev.total) * 100));
//         },
//       });
//       const data = response.data;
//       const hasScores = Array.isArray(data.threat_meta) && data.threat_meta.length > 0;

//       setResult(data);
//       setSearchTerm('');
//       setSevFilter('all');
//       setPage(1);
//       setVisibleCols(null);
//       setCatCol(null);
//       setSortKey(hasScores ? '@score' : '@row');
//       setSortDir(hasScores ? 'desc' : 'asc');
//       setLastRun({ dataset, model: modelType, fileName: file.name });
//       setHistory((h) =>
//         [
//           {
//             id: Date.now(),
//             at: new Date(),
//             dataset,
//             model: modelType,
//             fileName: file.name,
//             total: data.summary.total_records,
//             threats: data.summary.detected_threats,
//             rate: data.summary.total_records > 0
//               ? (data.summary.detected_threats / data.summary.total_records) * 100
//               : 0,
//           },
//           ...h,
//         ].slice(0, 10)
//       );
//       setEngine('online');
//       notify('Threat telemetry scan completed successfully.');
//     } catch (err) {
//       setError(errorMessage(err));
//       if (!err.response) setEngine('offline');
//     } finally {
//       setLoading(false);
//       setUploadPct(null);
//     }
//   };

//   const handleCompare = async () => {
//     if (!file) {
//       setCompareError('Upload a CSV log first, then run the comparison.');
//       return;
//     }
//     setComparing(true);
//     setCompareError(null);

//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('file', file);

//     try {
//       const response = await axios.post(`${API_URL}/compare`, formData, {
//         headers: { 'Content-Type': 'multipart/form-data' },
//         timeout: 1200000,
//       });
//       setCompareResult({ ...response.data, file: file.name });
//       notify('Model comparison completed.');
//     } catch (err) {
//       setCompareError(errorMessage(err));
//     } finally {
//       setComparing(false);
//     }
//   };

//   /* ----- derived data ----- */
//   const threats = useMemo(() => {
//     if (!result || !result.threat_details) return [];
//     const meta = result.threat_meta || [];
//     return result.threat_details.map((data, id) => ({ id, data, meta: meta[id] || null }));
//   }, [result]);

//   const hasMeta = threats.length > 0 && threats[0].meta !== null;
//   const allCols = useMemo(() => (threats.length ? Object.keys(threats[0].data) : []), [threats]);
//   const defaultCols = useMemo(
//     () => allCols.filter((c) => c !== 'predicted_status').slice(0, 3),
//     [allCols]
//   );
//   const shownCols = visibleCols ? allCols.filter((c) => visibleCols.includes(c)) : defaultCols;

//   const filteredThreats = useMemo(() => {
//     const q = searchTerm.trim().toLowerCase();
//     return threats.filter((t) => {
//       if (sevFilter !== 'all' && t.meta?.severity !== sevFilter) return false;
//       if (!q) return true;
//       return (
//         Object.values(t.data).some((val) => String(val).toLowerCase().includes(q)) ||
//         Boolean(t.meta && t.meta.severity.includes(q))
//       );
//     });
//   }, [threats, searchTerm, sevFilter]);

//   const sortedThreats = useMemo(() => {
//     const dir = sortDir === 'asc' ? 1 : -1;
//     return [...filteredThreats].sort((a, b) => {
//       let r;
//       if (sortKey === '@row') r = a.id - b.id;
//       else if (sortKey === '@score') r = compareValues(a.meta?.score, b.meta?.score);
//       else if (sortKey === '@severity') {
//         r = (SEV_RANK[a.meta?.severity] || 0) - (SEV_RANK[b.meta?.severity] || 0)
//           || compareValues(a.meta?.score, b.meta?.score);
//       } else r = compareValues(a.data[sortKey], b.data[sortKey]);
//       return r * dir;
//     });
//   }, [filteredThreats, sortKey, sortDir]);

//   const pageCount = Math.max(1, Math.ceil(sortedThreats.length / pageSize));
//   const safePage = Math.min(page, pageCount);
//   const pageRows = sortedThreats.slice((safePage - 1) * pageSize, safePage * pageSize);
//   const rangeStart = sortedThreats.length ? (safePage - 1) * pageSize + 1 : 0;
//   const rangeEnd = Math.min(safePage * pageSize, sortedThreats.length);

//   const threatRate = useMemo(() => {
//     if (!result || !result.summary) return 0;
//     const total = Number(result.summary.total_records);
//     const flagged = Number(result.summary.detected_threats);
//     return total > 0 ? Math.min(100, (flagged / total) * 100) : 0;
//   }, [result]);

//   const analytics = useMemo(() => {
//     if (!threats.length) return null;
//     const sev = { high: 0, medium: 0, low: 0 };
//     threats.forEach((t) => {
//       if (t.meta && t.meta.severity in sev) sev[t.meta.severity] += 1;
//     });
//     return {
//       sev,
//       hasSev: sev.high + sev.medium + sev.low > 0,
//       catCols: findCategoricalCols(threats, allCols),
//       timeline: buildTimeline(threats, allCols),
//     };
//   }, [threats, allCols]);

//   const truncated = Boolean(result?.summary?.threats_truncated);
//   const sevTotals = result?.summary?.severity_counts || (analytics ? analytics.sev : null);
//   const catCols = analytics ? analytics.catCols : [];
//   const activeCat =
//     catCol && catCols.includes(catCol)
//       ? catCol
//       : catCols.find((c) => /attack|cat|proto|service|label|port|\bip\b|addr/i.test(c)) || catCols[0] || null;
//   const topList = useMemo(() => (activeCat ? topCounts(threats, activeCat) : []), [threats, activeCat]);

//   /* ----- handlers ----- */
//   const onSort = (key) => {
//     setPage(1);
//     if (key === sortKey) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
//     else {
//       setSortKey(key);
//       setSortDir(key === '@score' || key === '@severity' ? 'desc' : 'asc');
//     }
//   };

//   const toggleCol = (c) =>
//     setVisibleCols((cur) => {
//       const base = cur || defaultCols;
//       return base.includes(c) ? base.filter((x) => x !== c) : [...base, c];
//     });

//   const exportRows = () =>
//     sortedThreats.map(({ id, data, meta }) => ({
//       row: id + 1,
//       ...(meta ? { severity: meta.severity, threat_score: meta.score } : {}),
//       ...data,
//     }));

//   const exportName = () => {
//     const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, '');
//     const run = lastRun || { dataset, model: modelType };
//     return `ai-siem-threats-${run.dataset}-${run.model}-${stamp}`;
//   };

//   const exportCsv = () => {
//     const rows = exportRows();
//     if (!rows.length) return;
//     const cols = Object.keys(rows[0]);
//     const text = [cols.map(csvCell).join(','), ...rows.map((r) => cols.map((c) => csvCell(r[c])).join(','))].join('\n');
//     downloadText(`${exportName()}.csv`, text, 'text/csv;charset=utf-8');
//     notify(`Exported ${num(rows.length)} threats as CSV.`);
//   };

//   const exportJson = () => {
//     const rows = exportRows();
//     if (!rows.length) return;
//     downloadText(`${exportName()}.json`, JSON.stringify(rows, null, 2), 'application/json');
//     notify(`Exported ${num(rows.length)} threats as JSON.`);
//   };

//   const handleRowKey = (e, threat) => {
//     if (e.key === 'Enter' || e.key === ' ') {
//       e.preventDefault();
//       setSelectedThreat(threat);
//     }
//   };

//   const busy = loading || comparing;
//   const engineText = {
//     checking: 'Waking up engine...',
//     online: 'Detection engine online',
//     offline: 'Backend offline',
//   }[engine];
//   const sortProps = { sortKey, sortDir, onSort };

//   return (
//     <div className="siem">
//       {/* TOAST */}
//       {toast && (
//         <div className="toast" role="status" aria-live="polite">
//           <span className="toast-dot" />
//           <span>
//             <strong>AI-SIEM:</strong> {toast}
//           </span>
//         </div>
//       )}

//       {/* HEADER */}
//       <header className="siem-header">
//         <div className="brand">
//           <svg className="brand-logo" viewBox="0 0 32 32" aria-hidden="true">
//             <path d="M16 3l11 4v8c0 7-4.6 12.3-11 14C9.6 27.3 5 22 5 15V7z" />
//             <path d="M11 16l3.5 3.5L21 12.5" />
//           </svg>
//           <div>
//             <h1 className="brand-title">AI-SIEM</h1>
//             <p className="brand-tagline">
//               AI-driven Security Information and Event Management for intrusion detection
//             </p>
//           </div>
//         </div>
//         <div className={`engine-status ${busy ? 'is-busy' : `is-${engine}`}`}>
//           <span className="engine-dot" />
//           <span>{busy ? 'Analyzing logs' : engineText}</span>
//           {!busy && engine === 'offline' && (
//             <button type="button" className="link-btn" onClick={checkEngine}>Retry</button>
//           )}
//         </div>
//       </header>

//       {API_URL_MISSING && (
//         <div className="alert-warn" role="alert" style={{ margin: '12px 24px' }}>
//           <strong>API URL not set.</strong> This build was made without VITE_API_URL, so it is calling{' '}
//           {API_HOST}. Set VITE_API_URL on the static site and redeploy with a cleared build cache.
//         </div>
//       )}
//       {engine === 'online' && backendOutdated && (
//         <div className="alert-warn" role="alert" style={{ margin: '12px 24px' }}>
//           <strong>Outdated backend.</strong> The server at {API_HOST} is not running the latest code, so scans
//           may fail with errors such as a missing saved_models file. Redeploy the backend service from the
//           latest commit, then reload this page.
//         </div>
//       )}

//       <main className="layout">
//         {/* LEFT: SCAN CONTROLS */}
//         <section className="panel controls" aria-labelledby="controls-title">
//           <div className="panel-head">
//             <h2 className="panel-title" id="controls-title">Scan setup</h2>
//             <span className="tag">v3.0</span>
//           </div>

//           <form onSubmit={handleScan} className="scan-form">
//             <div>
//               <label className="field-label" htmlFor="dataset">Target dataset</label>
//               <select id="dataset" className="field-input" value={dataset} onChange={(e) => setDataset(e.target.value)}>
//                 {DATASETS.map((d) => (
//                   <option key={d.value} value={d.value}>{d.label}</option>
//                 ))}
//               </select>
//             </div>

//             <div>
//               <label className="field-label" htmlFor="model">Detection model</label>
//               <select id="model" className="field-input" value={modelType} onChange={(e) => setModelType(e.target.value)}>
//                 {MODELS.map((m) => (
//                   <option key={m.value} value={m.value}>{m.label}</option>
//                 ))}
//               </select>
//             </div>

//             <div>
//               <label className="field-label" htmlFor="logs">Security logs (CSV)</label>
//               <div className={`dropzone ${file ? 'has-file' : ''}`}>
//                 <input id="logs" type="file" accept=".csv,text/csv,application/vnd.ms-excel" className="dropzone-input" onChange={handleFile} />
//                 <svg className="dropzone-icon" viewBox="0 0 24 24" aria-hidden="true">
//                   <path d="M12 16V4M7 9l5-5 5 5M4 16v3a1 1 0 001 1h14a1 1 0 001-1v-3" />
//                 </svg>
//                 {file ? (
//                   <>
//                     <span className="dropzone-file">{file.name}</span>
//                     <span className="dropzone-meta">{formatBytes(file.size)}</span>
//                   </>
//                 ) : (
//                   <span>
//                     Drag a CSV log here or <span className="dropzone-link">browse</span>
//                     <span className="dropzone-meta">CSV only, up to {MAX_UPLOAD_MB} MB</span>
//                   </span>
//                 )}
//               </div>
//               {schemaCheck && schemaCheck.dataset === dataset && schemaCheck.missing.length > 0 && (
//                 <div className="alert-warn" role="alert">
//                   <strong>Columns missing.</strong> This file lacks {schemaCheck.missing.length} of the{' '}
//                   {schemaCheck.required} columns the {DATASET_SHORT[dataset]} model needs, such as{' '}
//                   {schemaCheck.missing.slice(0, 3).map((c) => `"${c}"`).join(', ')}. Check the dataset
//                   selection or the file before scanning.
//                 </div>
//               )}
//               {schemaCheck && schemaCheck.dataset === dataset && schemaCheck.missing.length === 0 && (
//                 <p className="field-ok">All {schemaCheck.required} required columns found.</p>
//               )}
//             </div>

//             <button type="submit" disabled={loading} className="scan-btn">
//               {loading && <span className="spinner" aria-hidden="true" />}
//               {loading ? 'Analyzing logs...' : 'Run threat scan'}
//             </button>
//           </form>

//           {loading && (
//             <div className="progress" aria-live="polite">
//               <div className="progress-track">
//                 <span
//                   className={`progress-fill ${uploadPct === 100 ? 'is-indeterminate' : ''}`}
//                   style={uploadPct === 100 ? undefined : { width: `${uploadPct || 0}%` }}
//                 />
//               </div>
//               <div className="progress-label">
//                 <span>{uploadPct === 100 ? 'Model is analyzing the logs' : 'Uploading logs'}</span>
//                 {uploadPct !== 100 && <span>{uploadPct || 0}%</span>}
//               </div>
//             </div>
//           )}

//           {error && (
//             <div className="alert-error" role="alert">
//               <strong>Error:</strong> {error}
//             </div>
//           )}

//           <div className="panel-foot">
//             <span>Endpoint</span>
//             <span>{API_HOST}</span>
//           </div>
//         </section>

//         {/* RIGHT: SUMMARY + TABS */}
//         <div className="results">
//           {result && (
//             <>
//               <div className="stats">
//                 <div className="stat">
//                   <div>
//                     <p className="stat-label">Total packets</p>
//                     <p className="stat-value">{num(result.summary.total_records)}</p>
//                   </div>
//                 </div>
//                 <div className="stat stat--green">
//                   <div>
//                     <p className="stat-label">Normal traffic</p>
//                     <p className="stat-value">{num(result.summary.normal_traffic)}</p>
//                   </div>
//                 </div>
//                 <div className="stat stat--magenta">
//                   <div>
//                     <p className="stat-label">Threats flagged</p>
//                     <p className="stat-value">{num(result.summary.detected_threats)}</p>
//                   </div>
//                   <div
//                     className="ring"
//                     style={{ '--pct': threatRate }}
//                     role="img"
//                     aria-label={`${threatRate.toFixed(1)} percent of records flagged`}
//                   >
//                     <span className="ring-text">{threatRate.toFixed(1)}%</span>
//                   </div>
//                 </div>
//                 {result.summary.elapsed_seconds != null && (
//                   <div className="stat stat--amber">
//                     <div>
//                       <p className="stat-label">Scan time</p>
//                       <p className="stat-value">{result.summary.elapsed_seconds}s</p>
//                     </div>
//                   </div>
//                 )}
//               </div>
//               {lastRun && (
//                 <div className="run-info">
//                   <span className="tag">{DATASET_SHORT[lastRun.dataset]}</span>
//                   <span className="tag">{MODEL_SHORT[lastRun.model]}</span>
//                   <span className="tag">{lastRun.fileName}</span>
//                 </div>
//               )}
//             </>
//           )}

//           <section className={`panel feed ${loading ? 'is-scanning' : ''}`}>
//             <div className="tabs" role="tablist" aria-label="Dashboard views">
//               {TABS.map(([key, label]) => (
//                 <button
//                   key={key}
//                   type="button"
//                   role="tab"
//                   id={`tab-${key}`}
//                   aria-selected={tab === key}
//                   aria-controls={`panel-${key}`}
//                   className="tab"
//                   onClick={() => setTab(key)}
//                 >
//                   {label}
//                 </button>
//               ))}
//             </div>

//             {/* ---------- THREAT FEED ---------- */}
//             {tab === 'feed' && (
//               <div role="tabpanel" id="panel-feed" aria-labelledby="tab-feed">
//                 {!result ? (
//                   <div className="empty">
//                     <strong>{loading ? 'Analyzing your logs...' : 'No scan yet'}</strong>
//                     <span>
//                       {loading
//                         ? 'Detected threats will appear here as soon as the scan finishes.'
//                         : 'Choose a dataset and model, upload a CSV log, then run the threat scan.'}
//                     </span>
//                   </div>
//                 ) : threats.length === 0 ? (
//                   <div className="empty empty--safe">
//                     <strong>No threats detected</strong>
//                     <span>Zero malicious anomalies were found in this batch.</span>
//                   </div>
//                 ) : (
//                   <>
//                     {truncated && (
//                       <div className="banner" role="note">
//                         Showing the {num(result.summary.threats_returned)} highest-scoring threats out of{' '}
//                         {num(result.summary.detected_threats)}. Totals and severity counts cover all of them;
//                         exports include only the rows shown.
//                       </div>
//                     )}
//                     <div className="toolbar">
//                       <div className="toolbar-actions">
//                         <span className="tag tag-hot">{num(sortedThreats.length)} flagged</span>
//                         <input
//                           type="text"
//                           className="search-input"
//                           placeholder="Filter threats..."
//                           aria-label="Filter threats"
//                           value={searchTerm}
//                           onChange={(e) => {
//                             setSearchTerm(e.target.value);
//                             setPage(1);
//                           }}
//                         />
//                         {hasMeta && analytics && (
//                           <div className="seg-group" role="group" aria-label="Filter by severity">
//                             {['all', 'high', 'medium', 'low'].map((level) => (
//                               <button
//                                 key={level}
//                                 type="button"
//                                 className={`seg seg--${level} ${sevFilter === level ? 'is-active' : ''}`}
//                                 aria-pressed={sevFilter === level}
//                                 onClick={() => {
//                                   setSevFilter(level);
//                                   setPage(1);
//                                 }}
//                               >
//                                 {level === 'all' ? 'All' : level}
//                                 <span className="seg-count">
//                                   {level === 'all' ? num(threats.length) : num(analytics.sev[level])}
//                                 </span>
//                               </button>
//                             ))}
//                           </div>
//                         )}
//                       </div>
//                       <div className="toolbar-actions">
//                         <div className="menu-wrap">
//                           <button
//                             type="button"
//                             className="btn-ghost"
//                             aria-expanded={showColMenu}
//                             onClick={() => setShowColMenu((s) => !s)}
//                           >
//                             Columns ({shownCols.length})
//                           </button>
//                           {showColMenu && (
//                             <>
//                               <div className="menu-scrim" onClick={() => setShowColMenu(false)} />
//                               <div className="menu" role="group" aria-label="Choose columns">
//                                 {allCols.map((c) => (
//                                   <label key={c} className="menu-item">
//                                     <input type="checkbox" checked={shownCols.includes(c)} onChange={() => toggleCol(c)} />
//                                     <span>{c}</span>
//                                   </label>
//                                 ))}
//                               </div>
//                             </>
//                           )}
//                         </div>
//                         <button type="button" className="btn-ghost" onClick={exportCsv}>Export CSV</button>
//                         <button type="button" className="btn-ghost" onClick={exportJson}>Export JSON</button>
//                       </div>
//                     </div>

//                     {sortedThreats.length === 0 ? (
//                       <div className="empty">
//                         <strong>No matches</strong>
//                         <span>No threats match your filter. Try a different keyword.</span>
//                       </div>
//                     ) : (
//                       <>
//                         <div className="feed-scroll">
//                           <table className="threat-table">
//                             <thead>
//                               <tr>
//                                 <SortHeader k="@row" label="Row" {...sortProps} />
//                                 {hasMeta ? <SortHeader k="@severity" label="Severity" {...sortProps} /> : <th>Status</th>}
//                                 {hasMeta && <SortHeader k="@score" label="Score" {...sortProps} />}
//                                 {shownCols.map((c) => (
//                                   <SortHeader key={c} k={c} label={c} {...sortProps} />
//                                 ))}
//                                 <th className="col-action">Action</th>
//                               </tr>
//                             </thead>
//                             <tbody>
//                               {pageRows.map((t) => (
//                                 <tr
//                                   key={t.id}
//                                   className="threat-row"
//                                   tabIndex={0}
//                                   onClick={() => setSelectedThreat(t)}
//                                   onKeyDown={(e) => handleRowKey(e, t)}
//                                 >
//                                   <td className="col-index">#{t.id + 1}</td>
//                                   <td><SeverityBadge severity={t.meta?.severity} /></td>
//                                   {hasMeta && (
//                                     <td className="col-score">
//                                       <span className="score">
//                                         <span className="score-bar"><i style={{ width: `${Math.round(t.meta.score * 100)}%` }} /></span>
//                                         {t.meta.score.toFixed(3)}
//                                       </span>
//                                     </td>
//                                   )}
//                                   {shownCols.map((c) => (
//                                     <td key={c} className="col-attr" data-label={c} title={`${c}: ${t.data[c]}`}>
//                                       {t.data[c] === null ? 'null' : String(t.data[c])}
//                                     </td>
//                                   ))}
//                                   <td className="col-action">
//                                     <button
//                                       type="button"
//                                       className="btn-ghost"
//                                       onClick={(e) => {
//                                         e.stopPropagation();
//                                         setSelectedThreat(t);
//                                       }}
//                                     >
//                                       Inspect
//                                     </button>
//                                   </td>
//                                 </tr>
//                               ))}
//                             </tbody>
//                           </table>
//                         </div>

//                         <div className="pager">
//                           <span>
//                             {num(rangeStart)}-{num(rangeEnd)} of {num(sortedThreats.length)}
//                           </span>
//                           <div className="pager-controls">
//                             <label htmlFor="page-size">Rows per page</label>
//                             <select
//                               id="page-size"
//                               className="field-input select-sm"
//                               value={pageSize}
//                               onChange={(e) => {
//                                 setPageSize(Number(e.target.value));
//                                 setPage(1);
//                               }}
//                             >
//                               {PAGE_SIZES.map((s) => (
//                                 <option key={s} value={s}>{s}</option>
//                               ))}
//                             </select>
//                             <button type="button" className="btn-ghost" disabled={safePage <= 1} onClick={() => setPage(safePage - 1)}>
//                               Previous
//                             </button>
//                             <span>Page {safePage} of {pageCount}</span>
//                             <button type="button" className="btn-ghost" disabled={safePage >= pageCount} onClick={() => setPage(safePage + 1)}>
//                               Next
//                             </button>
//                           </div>
//                         </div>
//                       </>
//                     )}
//                   </>
//                 )}
//               </div>
//             )}

//             {/* ---------- ANALYTICS ---------- */}
//             {tab === 'analytics' && (
//               <div role="tabpanel" id="panel-analytics" aria-labelledby="tab-analytics">
//                 {!result ? (
//                   <div className="empty">
//                     <strong>No data to chart</strong>
//                     <span>Run a threat scan to see charts and evaluation metrics.</span>
//                   </div>
//                 ) : (
//                   <div className="analytics">
//                     {truncated && (
//                       <div className="banner card--wide" role="note">
//                         Severity totals and the donut cover all {num(result.summary.detected_threats)} threats.
//                         The value and time charts use the {num(result.summary.threats_returned)} highest-scoring ones.
//                       </div>
//                     )}
//                     <div className="card">
//                       <h3 className="card-title">Normal vs threat traffic</h3>
//                       <div className="donut-wrap">
//                         <div className="donut" style={{ '--p': threatRate }} role="img" aria-label={`${threatRate.toFixed(1)} percent flagged`}>
//                           <div className="donut-center">
//                             <strong>{threatRate.toFixed(1)}%</strong>
//                             <span>flagged</span>
//                           </div>
//                         </div>
//                         <ul className="legend">
//                           <li><i className="dot dot--threat" />Threats: {num(result.summary.detected_threats)}</li>
//                           <li><i className="dot dot--normal" />Normal: {num(result.summary.normal_traffic)}</li>
//                         </ul>
//                       </div>
//                     </div>

//                     {analytics && analytics.hasSev && sevTotals && (
//                       <div className="card">
//                         <h3 className="card-title">Threats by severity</h3>
//                         <BarList
//                           items={[
//                             { label: 'High', value: sevTotals.high, color: 'var(--red)' },
//                             { label: 'Medium', value: sevTotals.medium, color: 'var(--amber)' },
//                             { label: 'Low', value: sevTotals.low, color: 'var(--cyan)' },
//                           ]}
//                         />
//                       </div>
//                     )}

//                     {catCols.length > 0 && (
//                       <div className="card">
//                         <div className="card-head">
//                           <h3 className="card-title">Most common values</h3>
//                           <select
//                             className="field-input select-sm"
//                             aria-label="Column to summarize"
//                             value={activeCat || ''}
//                             onChange={(e) => setCatCol(e.target.value)}
//                           >
//                             {catCols.map((c) => (
//                               <option key={c} value={c}>{c}</option>
//                             ))}
//                           </select>
//                         </div>
//                         <BarList items={topList} />
//                       </div>
//                     )}

//                     {analytics && analytics.timeline && (
//                       <div className="card card--wide">
//                         <h3 className="card-title">Threats over time ({analytics.timeline.col})</h3>
//                         <div className="timeline" role="img" aria-label="Threat count over time">
//                           {analytics.timeline.counts.map((c, i) => (
//                             <span
//                               key={i}
//                               title={`${c} threats`}
//                               style={{ height: `${(c / Math.max(1, ...analytics.timeline.counts)) * 100}%` }}
//                             />
//                           ))}
//                         </div>
//                         <div className="timeline-axis">
//                           <span>{new Date(analytics.timeline.min).toLocaleString()}</span>
//                           <span>{new Date(analytics.timeline.max).toLocaleString()}</span>
//                         </div>
//                       </div>
//                     )}

//                     <div className="card card--wide">
//                       <h3 className="card-title">Detection accuracy</h3>
//                       {result.metrics ? (
//                         <MetricsPanel metrics={result.metrics} />
//                       ) : (
//                         <p className="note">
//                           Add a &quot;label&quot; column to your CSV to see accuracy, precision, recall, F1 and a
//                           confusion matrix for this scan.
//                         </p>
//                       )}
//                     </div>
//                   </div>
//                 )}
//               </div>
//             )}

//             {/* ---------- MODEL COMPARISON ---------- */}
//             {tab === 'compare' && (
//               <div role="tabpanel" id="panel-compare" aria-labelledby="tab-compare">
//                 <div className="toolbar">
//                   <p className="note note--flush">
//                     Runs your uploaded CSV through all eight models on {DATASET_SHORT[dataset]}.
//                     Large files can take a few minutes.
//                   </p>
//                   <button type="button" className="scan-btn scan-btn--inline" disabled={comparing || loading} onClick={handleCompare}>
//                     {comparing && <span className="spinner" aria-hidden="true" />}
//                     {comparing ? 'Comparing models...' : 'Compare all models'}
//                   </button>
//                 </div>
//                 {compareError && (
//                   <div className="alert-error" role="alert">
//                     <strong>Error:</strong> {compareError}
//                   </div>
//                 )}
//                 {compareResult ? (
//                   <CompareTable data={compareResult} />
//                 ) : (
//                   !compareError && (
//                     <div className="empty">
//                       <strong>{comparing ? 'Running every model...' : 'No comparison yet'}</strong>
//                       <span>
//                         {comparing
//                           ? 'Results appear here when all models have finished.'
//                           : 'Upload a CSV, choose a dataset, then compare all models to see where they agree.'}
//                       </span>
//                     </div>
//                   )
//                 )}
//               </div>
//             )}

//             {/* ---------- HISTORY ---------- */}
//             {tab === 'history' && (
//               <div role="tabpanel" id="panel-history" aria-labelledby="tab-history">
//                 {history.length === 0 ? (
//                   <div className="empty">
//                     <strong>No scans yet</strong>
//                     <span>Your last 10 scans from this session will be listed here for comparison.</span>
//                   </div>
//                 ) : (
//                   <>
//                     <div className="toolbar">
//                       <p className="note note--flush">Scan summaries from this session. Results are not stored.</p>
//                       <button type="button" className="btn-ghost" onClick={() => setHistory([])}>Clear history</button>
//                     </div>
//                     <HistoryTable history={history} />
//                   </>
//                 )}
//               </div>
//             )}
//           </section>
//         </div>
//       </main>

//       {/* INSPECT MODAL */}
//       {selectedThreat && (
//         <div className="modal-backdrop" onClick={() => setSelectedThreat(null)}>
//           <div
//             className="modal"
//             role="dialog"
//             aria-modal="true"
//             aria-labelledby="inspector-title"
//             onClick={(e) => e.stopPropagation()}
//           >
//             <div className="modal-head">
//               <h3 className="panel-title" id="inspector-title">Packet telemetry inspector</h3>
//               <button type="button" className="modal-close" aria-label="Close inspector" onClick={() => setSelectedThreat(null)}>
//                 &times;
//               </button>
//             </div>

//             <div className="modal-body">
//               {selectedThreat.meta && (
//                 <>
//                   <div className="inspect-summary">
//                     <SeverityBadge severity={selectedThreat.meta.severity} />
//                     <span>Threat score <strong>{selectedThreat.meta.score.toFixed(3)}</strong></span>
//                     <span>Similarity to normal traffic <strong>{selectedThreat.meta.similarity_to_normal.toFixed(3)}</strong></span>
//                     <span>CSV row <strong>{num(selectedThreat.meta.row)}</strong></span>
//                   </div>
//                   {selectedThreat.meta.unusual_events.length > 0 && (
//                     <div className="inspect-events">
//                       <h4>Most unusual events compared with normal traffic</h4>
//                       <div className="chips">
//                         {selectedThreat.meta.unusual_events.map((ev) => (
//                           <span className="chip" key={ev}>
//                             <span className="chip-val">{ev}</span>
//                           </span>
//                         ))}
//                       </div>
//                       <p>
//                         These event bins show up in this record far more than in the average normal record.
//                         They describe how the record differs from normal traffic, not the model&apos;s internal reasoning.
//                       </p>
//                     </div>
//                   )}
//                 </>
//               )}
//               {Object.entries(selectedThreat.data).map(([key, val]) => (
//                 <div key={key} className="kv-row">
//                   <span className="kv-key">{key}</span>
//                   <span className="kv-val">{val !== null ? String(val) : 'null'}</span>
//                 </div>
//               ))}
//             </div>

//             <div className="modal-foot">
//               <button type="button" className="scan-btn" onClick={() => setSelectedThreat(null)}>
//                 Close inspector
//               </button>
//             </div>
//           </div>
//         </div>
//       )}
//     </div>
//   );
// }


// ////////V5////////
// import React, { useState, useMemo, useEffect, useCallback } from 'react';
// import axios from 'axios';
// import './App1.css';

// // Render backend URL is the production fallback. You can override it with VITE_API_URL.
// const API_URL = (
//   import.meta.env.VITE_API_URL || 'https://cybersecurity-ann-api.onrender.com'
// ).trim().replace(/\/+$/, '');

// const API_HOST = API_URL.replace(/^https?:\/\//, '');
// // In a production build, a missing VITE_API_URL silently falls back to localhost
// const API_URL_MISSING = import.meta.env.PROD && !/^https:\/\//i.test(API_URL);
// const MAX_UPLOAD_MB = Number(import.meta.env.VITE_MAX_UPLOAD_MB || 30);
// const PAGE_SIZES = [10, 25, 50, 100];
// const SEV_RANK = { high: 3, medium: 2, low: 1 };

// const DATASETS = [
//   { value: 'cicids2017', label: 'CICIDS2017 (Network Flows)' },
//   { value: 'nsl_kdd', label: 'NSL-KDD (Signatures)' },
//   { value: 'unsw_nb15', label: 'UNSW-NB15 (Modern Threats)' },
// ];

// const MODELS = [
//   { value: 'fcnn', label: 'FCNN (Deep Neural Net)' },
//   { value: 'cnn', label: '1D-CNN (Spatial Extraction)' },
//   { value: 'lstm', label: 'LSTM (Temporal Sequence)' },
//   { value: 'random_forest', label: 'Random Forest' },
//   { value: 'decision_tree', label: 'Decision Tree' },
//   { value: 'svm', label: 'Support Vector Machine' },
//   { value: 'knn', label: 'K-Nearest Neighbors' },
//   { value: 'naive_bayes', label: 'Naive Bayes' },
// ];

// const DATASET_SHORT = { cicids2017: 'CICIDS2017', nsl_kdd: 'NSL-KDD', unsw_nb15: 'UNSW-NB15' };
// const MODEL_SHORT = {
//   fcnn: 'FCNN', cnn: '1D-CNN', lstm: 'LSTM', random_forest: 'Random Forest',
//   decision_tree: 'Decision Tree', svm: 'SVM', knn: 'KNN', naive_bayes: 'Naive Bayes',
// };
// const TABS = [
//   ['feed', 'Threat feed'],
//   ['analytics', 'Analytics'],
//   ['compare', 'Model comparison'],
//   ['history', 'Scan history'],
// ];

// /* ---------- helpers ---------- */
// const num = (n) => Number(n ?? 0).toLocaleString();

// const formatBytes = (b) =>
//   b < 1024 * 1024 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1024 / 1024).toFixed(1)} MB`;

// const isNil = (v) => v === null || v === undefined || v === '';

// function compareValues(a, b) {
//   if (isNil(a) || isNil(b)) return isNil(a) === isNil(b) ? 0 : isNil(a) ? -1 : 1;
//   const x = Number(a);
//   const y = Number(b);
//   if (!Number.isNaN(x) && !Number.isNaN(y)) return x - y;
//   return String(a).localeCompare(String(b));
// }

// function csvCell(v) {
//   if (v === null || v === undefined) return '';
//   let s = String(v);
//   // Log text can be attacker-controlled: stop spreadsheets from running it as a formula
//   if (typeof v === 'string' && /^[=+\-@]/.test(v) && Number.isNaN(Number(v))) s = `'${s}`;
//   return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
// }

// function downloadText(filename, text, mime) {
//   const url = URL.createObjectURL(new Blob([text], { type: mime }));
//   const a = document.createElement('a');
//   a.href = url;
//   a.download = filename;
//   document.body.appendChild(a);
//   a.click();
//   a.remove();
//   URL.revokeObjectURL(url);
// }

// function toTimestamp(v) {
//   if (isNil(v)) return NaN;
//   if (typeof v === 'number') return v >= 1e11 ? v : v >= 1e9 ? v * 1000 : NaN; // epoch ms / s
//   return Date.parse(String(v));
// }

// function buildTimeline(threats, cols, bins = 24) {
//   for (const col of cols.filter((c) => /time|date|stamp/i.test(c))) {
//     const stamps = [];
//     for (const t of threats) {
//       const ts = toTimestamp(t.data[col]);
//       if (!Number.isNaN(ts)) stamps.push(ts);
//     }
//     if (stamps.length < 2 || stamps.length < threats.length * 0.8) continue;
//     let min = Infinity;
//     let max = -Infinity;
//     for (const ts of stamps) {
//       if (ts < min) min = ts;
//       if (ts > max) max = ts;
//     }
//     if (min === max) continue;
//     const counts = new Array(bins).fill(0);
//     for (const ts of stamps) {
//       counts[Math.min(bins - 1, Math.floor(((ts - min) / (max - min)) * bins))] += 1;
//     }
//     return { col, min, max, counts };
//   }
//   return null;
// }

// function findCategoricalCols(threats, cols) {
//   const sample = threats.slice(0, 5000);
//   return cols.filter((c) => {
//     if (c === 'predicted_status') return false;
//     const seen = new Set();
//     for (const t of sample) seen.add(String(t.data[c]));
//     if (sample.length > 1 && seen.size < 2) return false; // a constant column says nothing
//     if (sample.length >= 3 && seen.size === sample.length) return false; // looks like an ID
//     return seen.size <= 25 || seen.size <= sample.length * 0.5; // includes repeated ports and IPs
//   });
// }

// function parseCsvLine(line) {
//   const out = [];
//   let cur = '';
//   let quoted = false;
//   for (let i = 0; i < line.length; i += 1) {
//     const ch = line[i];
//     if (quoted) {
//       if (ch === '"') {
//         if (line[i + 1] === '"') {
//           cur += '"';
//           i += 1;
//         } else quoted = false;
//       } else cur += ch;
//     } else if (ch === '"') quoted = true;
//     else if (ch === ',') {
//       out.push(cur);
//       cur = '';
//     } else cur += ch;
//   }
//   out.push(cur);
//   return out;
// }

// async function readCsvHeader(file) {
//   const text = await file.slice(0, 256 * 1024).text();
//   return parseCsvLine(text.replace(/^\uFEFF/, '').split(/\r?\n/)[0]).map((c) => c.trim());
// }

// function errorMessage(err) {
//   const detail = err.response?.data?.detail;
//   if (typeof detail === 'string') return detail;
//   if (err.response?.status === 413) return 'The file is too large for the server.';
//   if (err.response) return 'The server rejected this request. Check the dataset, model and CSV file.';
//   if (err.code === 'ECONNABORTED') return 'The request timed out. The server may be starting up, so try again in a minute.';
//   return `Could not reach the backend at ${API_HOST}. If it is on a free plan it may still be waking up, so wait a minute and retry.`;
// }

// function topCounts(threats, col, n = 8) {
//   const m = new Map();
//   threats.forEach((t) => {
//     const k = String(t.data[col]);
//     m.set(k, (m.get(k) || 0) + 1);
//   });
//   return [...m.entries()]
//     .sort((a, b) => b[1] - a[1])
//     .slice(0, n)
//     .map(([label, value]) => ({ label, value }));
// }

// /* ---------- small presentational pieces ---------- */
// function SeverityBadge({ severity }) {
//   if (!severity) return <span className="badge-threat">Threat detected</span>;
//   return <span className={`sev sev--${severity}`}>{severity}</span>;
// }

// function SortHeader({ k, label, sortKey, sortDir, onSort }) {
//   const active = sortKey === k;
//   return (
//     <th aria-sort={active ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}>
//       <button type="button" className="th-btn" onClick={() => onSort(k)}>
//         <span>{label}</span>
//         <span className="th-arrow" aria-hidden="true">
//           {active ? (sortDir === 'asc' ? '▲' : '▼') : '↕'}
//         </span>
//       </button>
//     </th>
//   );
// }

// function BarList({ items }) {
//   const max = Math.max(1, ...items.map((i) => i.value));
//   return (
//     <ul className="bars">
//       {items.map((i) => (
//         <li key={i.label}>
//           <span className="bar-label" title={i.label}>{i.label}</span>
//           <span className="bar-track">
//             <span
//               className="bar-fill"
//               style={{ width: `${(i.value / max) * 100}%`, ...(i.color ? { '--bar': i.color } : {}) }}
//             />
//           </span>
//           <span className="bar-value">{num(i.value)}</span>
//         </li>
//       ))}
//     </ul>
//   );
// }

// function MetricsPanel({ metrics }) {
//   const pct = (v) => `${(v * 100).toFixed(2)}%`;
//   const cm = metrics.confusion_matrix;
//   return (
//     <>
//       <div className="metric-grid">
//         {[['Accuracy', metrics.accuracy], ['Precision', metrics.precision], ['Recall', metrics.recall], ['F1 score', metrics.f1]].map(
//           ([label, v]) => (
//             <div className="metric" key={label}>
//               <span className="metric-label">{label}</span>
//               <strong className="metric-value">{pct(v)}</strong>
//             </div>
//           )
//         )}
//       </div>
//       <div className="cm" role="group" aria-label="Confusion matrix">
//         <span />
//         <span className="cm-head">Predicted normal</span>
//         <span className="cm-head">Predicted attack</span>
//         <span className="cm-head">Actual normal</span>
//         <span className="cm-cell cm-cell--ok">{num(cm.tn)}<small>true negatives</small></span>
//         <span className="cm-cell cm-cell--bad">{num(cm.fp)}<small>false alarms</small></span>
//         <span className="cm-head">Actual attack</span>
//         <span className="cm-cell cm-cell--bad">{num(cm.fn)}<small>missed attacks</small></span>
//         <span className="cm-cell cm-cell--ok">{num(cm.tp)}<small>true positives</small></span>
//       </div>
//       <p className="note">
//         Calculated on {num(metrics.labelled_records)} rows using the &quot;{metrics.label_column}&quot; column.
//         Values other than 0, normal or benign count as attacks.
//       </p>
//     </>
//   );
// }

// function CompareTable({ data }) {
//   const ag = data.agreement;
//   const hasF1 = data.models.some((m) => m.metrics);
//   return (
//     <>
//       <div className="run-info">
//         <span className="tag">{DATASET_SHORT[data.dataset] || data.dataset}</span>
//         <span className="tag">{data.file}</span>
//         <span className="tag">{num(data.total_records)} records</span>
//       </div>
//       {ag && (
//         <div className="agree">
//           <div className="agree-bar" role="img" aria-label="How many records the models agree on">
//             <span className="agree-seg agree-seg--threat" style={{ flexGrow: ag.unanimous_threat }} />
//             <span className="agree-seg agree-seg--split" style={{ flexGrow: ag.split }} />
//             <span className="agree-seg agree-seg--normal" style={{ flexGrow: ag.unanimous_normal }} />
//           </div>
//           <ul className="agree-legend">
//             <li><i className="dot dot--threat" />All {ag.models_compared} flag a threat: {num(ag.unanimous_threat)}</li>
//             <li><i className="dot dot--split" />Models disagree: {num(ag.split)}</li>
//             <li><i className="dot dot--normal" />All see normal: {num(ag.unanimous_normal)}</li>
//           </ul>
//         </div>
//       )}
//       <div className="table-wrap">
//         <table className="data-table">
//           <thead>
//             <tr>
//               <th>Model</th>
//               <th className="is-num">Threats</th>
//               <th className="is-num">Threat rate</th>
//               <th className="is-num">Time</th>
//               {hasF1 && <th className="is-num">F1 score</th>}
//               <th className="is-num">Agrees with majority</th>
//             </tr>
//           </thead>
//           <tbody>
//             {data.models.map((m) =>
//               m.status === 'ok' ? (
//                 <tr key={m.model}>
//                   <td>{MODEL_SHORT[m.model] || m.model}</td>
//                   <td className="is-num">{num(m.threats)}</td>
//                   <td className="is-num">{m.threat_rate}%</td>
//                   <td className="is-num">{m.seconds}s</td>
//                   {hasF1 && <td className="is-num">{m.metrics ? `${(m.metrics.f1 * 100).toFixed(2)}%` : '-'}</td>}
//                   <td className="is-num">{m.agrees_with_majority != null ? `${m.agrees_with_majority}%` : '-'}</td>
//                 </tr>
//               ) : (
//                 <tr key={m.model}>
//                   <td>{MODEL_SHORT[m.model] || m.model}</td>
//                   <td className="is-error" colSpan={hasF1 ? 5 : 4}>Could not run: {m.detail}</td>
//                 </tr>
//               )
//             )}
//           </tbody>
//         </table>
//       </div>
//     </>
//   );
// }

// function HistoryTable({ history }) {
//   return (
//     <div className="table-wrap">
//       <table className="data-table">
//         <thead>
//           <tr>
//             <th>Time</th>
//             <th>Dataset</th>
//             <th>Model</th>
//             <th>File</th>
//             <th className="is-num">Records</th>
//             <th className="is-num">Threats</th>
//             <th className="is-num">Rate</th>
//           </tr>
//         </thead>
//         <tbody>
//           {history.map((h) => (
//             <tr key={h.id}>
//               <td>{h.at.toLocaleTimeString()}</td>
//               <td>{DATASET_SHORT[h.dataset]}</td>
//               <td>{MODEL_SHORT[h.model]}</td>
//               <td className="cell-file" title={h.fileName}>{h.fileName}</td>
//               <td className="is-num">{num(h.total)}</td>
//               <td className="is-num">{num(h.threats)}</td>
//               <td className="is-num">{h.rate.toFixed(1)}%</td>
//             </tr>
//           ))}
//         </tbody>
//       </table>
//     </div>
//   );
// }

// /* ---------- main app ---------- */
// export default function App() {
//   const [dataset, setDataset] = useState('cicids2017');
//   const [modelType, setModelType] = useState('fcnn');
//   const [file, setFile] = useState(null);
//   const [loading, setLoading] = useState(false);
//   const [uploadPct, setUploadPct] = useState(null);
//   const [result, setResult] = useState(null);
//   const [lastRun, setLastRun] = useState(null);
//   const [error, setError] = useState(null);
//   const [selectedThreat, setSelectedThreat] = useState(null);
//   const [searchTerm, setSearchTerm] = useState('');
//   const [toast, setToast] = useState(null);
//   const [engine, setEngine] = useState('checking');
//   const [tab, setTab] = useState('feed');
//   const [sortKey, setSortKey] = useState('@score');
//   const [sortDir, setSortDir] = useState('desc');
//   const [page, setPage] = useState(1);
//   const [pageSize, setPageSize] = useState(25);
//   const [visibleCols, setVisibleCols] = useState(null);
//   const [showColMenu, setShowColMenu] = useState(false);
//   const [catCol, setCatCol] = useState(null);
//   const [compareResult, setCompareResult] = useState(null);
//   const [comparing, setComparing] = useState(false);
//   const [compareError, setCompareError] = useState(null);
//   const [history, setHistory] = useState([]);
//   const [sevFilter, setSevFilter] = useState('all');
//   const [schemaCheck, setSchemaCheck] = useState(null);
//   const [backendOutdated, setBackendOutdated] = useState(false);

//   const notify = (msg) => {
//     setToast(msg);
//     setTimeout(() => setToast(null), 3500);
//   };

//   // Real backend status. The long timeout covers free-tier cold starts (30-60 s).
//   const checkEngine = useCallback(() => {
//     setEngine('checking');
//     axios
//       .get(`${API_URL}/health`, { timeout: 70000 })
//       .then(() => {
//         setEngine('online');
//         // Only the current backend answers "/" with this service name; older ones return 404
//         axios
//           .get(`${API_URL}/`, { timeout: 15000 })
//           .then((r) => setBackendOutdated(r.data?.service !== 'AI-SIEM API'))
//           .catch(() => setBackendOutdated(true));
//       })
//       .catch((err) => setEngine(err.response ? 'online' : 'offline'));
//   }, []);

//   useEffect(() => {
//     checkEngine();
//   }, [checkEngine]);

//   // Escape closes the inspector and the column menu
//   useEffect(() => {
//     if (!selectedThreat && !showColMenu) return undefined;
//     const onKey = (e) => {
//       if (e.key === 'Escape') {
//         setSelectedThreat(null);
//         setShowColMenu(false);
//       }
//     };
//     window.addEventListener('keydown', onKey);
//     return () => window.removeEventListener('keydown', onKey);
//   }, [selectedThreat, showColMenu]);

//   // Compare the CSV header with the columns the chosen dataset's model needs
//   useEffect(() => {
//     if (!file) {
//       setSchemaCheck(null);
//       return undefined;
//     }
//     let cancelled = false;
//     (async () => {
//       try {
//         const [{ data }, header] = await Promise.all([
//           axios.get(`${API_URL}/schema/${dataset}`, { timeout: 90000 }),
//           readCsvHeader(file),
//         ]);
//         if (cancelled) return;
//         const have = new Set(header);
//         setSchemaCheck({
//           dataset,
//           required: data.required_columns.length,
//           missing: data.required_columns.filter((c) => !have.has(c)),
//         });
//       } catch {
//         if (!cancelled) setSchemaCheck(null); // older backend or unreadable file: skip the check
//       }
//     })();
//     return () => {
//       cancelled = true;
//     };
//   }, [file, dataset]);

//   const handleFile = (e) => {
//     const f = e.target.files[0];
//     if (!f) return;
//     if (!f.name.toLowerCase().endsWith('.csv')) {
//       setError('Only .csv files are supported. Export your security logs as CSV and try again.');
//       return;
//     }
//     if (f.size > MAX_UPLOAD_MB * 1024 * 1024) {
//       setError(`This file is ${formatBytes(f.size)}. The upload limit is ${MAX_UPLOAD_MB} MB.`);
//       return;
//     }
//     setError(null);
//     setFile(f);
//     setCompareResult(null);
//     setCompareError(null);
//   };

//   const handleScan = async (e) => {
//     e.preventDefault();
//     if (!file) {
//       setError('Please upload a valid security log CSV file.');
//       return;
//     }

//     setLoading(true);
//     setError(null);
//     setResult(null);
//     setSelectedThreat(null);
//     setUploadPct(0);

//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('model_type', modelType);
//     formData.append('file', file);

//     try {
//       const response = await axios.post(`${API_URL}/predict`, formData, {
//         timeout: 600000,
//         onUploadProgress: (ev) => {
//           if (ev.total) setUploadPct(Math.round((ev.loaded / ev.total) * 100));
//         },
//       });
//       const data = response.data;
//       const hasScores = Array.isArray(data.threat_meta) && data.threat_meta.length > 0;

//       setResult(data);
//       setSearchTerm('');
//       setSevFilter('all');
//       setPage(1);
//       setVisibleCols(null);
//       setCatCol(null);
//       setSortKey(hasScores ? '@score' : '@row');
//       setSortDir(hasScores ? 'desc' : 'asc');
//       setLastRun({ dataset, model: modelType, fileName: file.name });
//       setHistory((h) =>
//         [
//           {
//             id: Date.now(),
//             at: new Date(),
//             dataset,
//             model: modelType,
//             fileName: file.name,
//             total: data.summary.total_records,
//             threats: data.summary.detected_threats,
//             rate: data.summary.total_records > 0
//               ? (data.summary.detected_threats / data.summary.total_records) * 100
//               : 0,
//           },
//           ...h,
//         ].slice(0, 10)
//       );
//       setEngine('online');
//       notify('Threat telemetry scan completed successfully.');
//     } catch (err) {
//       setError(errorMessage(err));
//       if (!err.response) setEngine('offline');
//     } finally {
//       setLoading(false);
//       setUploadPct(null);
//     }
//   };

//   const handleCompare = async () => {
//     if (!file) {
//       setCompareError('Upload a CSV log first, then run the comparison.');
//       return;
//     }
//     setComparing(true);
//     setCompareError(null);

//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('file', file);

//     try {
//       const response = await axios.post(`${API_URL}/compare`, formData, {
//         timeout: 1200000,
//       });
//       setCompareResult({ ...response.data, file: file.name });
//       notify('Model comparison completed.');
//     } catch (err) {
//       setCompareError(errorMessage(err));
//     } finally {
//       setComparing(false);
//     }
//   };

//   /* ----- derived data ----- */
//   const threats = useMemo(() => {
//     if (!result || !result.threat_details) return [];
//     const meta = result.threat_meta || [];
//     return result.threat_details.map((data, id) => ({ id, data, meta: meta[id] || null }));
//   }, [result]);

//   const hasMeta = threats.length > 0 && threats[0].meta !== null;
//   const allCols = useMemo(() => (threats.length ? Object.keys(threats[0].data) : []), [threats]);
//   const defaultCols = useMemo(
//     () => allCols.filter((c) => c !== 'predicted_status').slice(0, 3),
//     [allCols]
//   );
//   const shownCols = visibleCols ? allCols.filter((c) => visibleCols.includes(c)) : defaultCols;

//   const filteredThreats = useMemo(() => {
//     const q = searchTerm.trim().toLowerCase();
//     return threats.filter((t) => {
//       if (sevFilter !== 'all' && t.meta?.severity !== sevFilter) return false;
//       if (!q) return true;
//       return (
//         Object.values(t.data).some((val) => String(val).toLowerCase().includes(q)) ||
//         Boolean(t.meta && t.meta.severity.includes(q))
//       );
//     });
//   }, [threats, searchTerm, sevFilter]);

//   const sortedThreats = useMemo(() => {
//     const dir = sortDir === 'asc' ? 1 : -1;
//     return [...filteredThreats].sort((a, b) => {
//       let r;
//       if (sortKey === '@row') r = a.id - b.id;
//       else if (sortKey === '@score') r = compareValues(a.meta?.score, b.meta?.score);
//       else if (sortKey === '@severity') {
//         r = (SEV_RANK[a.meta?.severity] || 0) - (SEV_RANK[b.meta?.severity] || 0)
//           || compareValues(a.meta?.score, b.meta?.score);
//       } else r = compareValues(a.data[sortKey], b.data[sortKey]);
//       return r * dir;
//     });
//   }, [filteredThreats, sortKey, sortDir]);

//   const pageCount = Math.max(1, Math.ceil(sortedThreats.length / pageSize));
//   const safePage = Math.min(page, pageCount);
//   const pageRows = sortedThreats.slice((safePage - 1) * pageSize, safePage * pageSize);
//   const rangeStart = sortedThreats.length ? (safePage - 1) * pageSize + 1 : 0;
//   const rangeEnd = Math.min(safePage * pageSize, sortedThreats.length);

//   const threatRate = useMemo(() => {
//     if (!result || !result.summary) return 0;
//     const total = Number(result.summary.total_records);
//     const flagged = Number(result.summary.detected_threats);
//     return total > 0 ? Math.min(100, (flagged / total) * 100) : 0;
//   }, [result]);

//   const analytics = useMemo(() => {
//     if (!threats.length) return null;
//     const sev = { high: 0, medium: 0, low: 0 };
//     threats.forEach((t) => {
//       if (t.meta && t.meta.severity in sev) sev[t.meta.severity] += 1;
//     });
//     return {
//       sev,
//       hasSev: sev.high + sev.medium + sev.low > 0,
//       catCols: findCategoricalCols(threats, allCols),
//       timeline: buildTimeline(threats, allCols),
//     };
//   }, [threats, allCols]);

//   const truncated = Boolean(result?.summary?.threats_truncated);
//   const sevTotals = result?.summary?.severity_counts || (analytics ? analytics.sev : null);
//   const catCols = analytics ? analytics.catCols : [];
//   const activeCat =
//     catCol && catCols.includes(catCol)
//       ? catCol
//       : catCols.find((c) => /attack|cat|proto|service|label|port|\bip\b|addr/i.test(c)) || catCols[0] || null;
//   const topList = useMemo(() => (activeCat ? topCounts(threats, activeCat) : []), [threats, activeCat]);

//   /* ----- handlers ----- */
//   const onSort = (key) => {
//     setPage(1);
//     if (key === sortKey) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
//     else {
//       setSortKey(key);
//       setSortDir(key === '@score' || key === '@severity' ? 'desc' : 'asc');
//     }
//   };

//   const toggleCol = (c) =>
//     setVisibleCols((cur) => {
//       const base = cur || defaultCols;
//       return base.includes(c) ? base.filter((x) => x !== c) : [...base, c];
//     });

//   const exportRows = () =>
//     sortedThreats.map(({ id, data, meta }) => ({
//       row: id + 1,
//       ...(meta ? { severity: meta.severity, threat_score: meta.score } : {}),
//       ...data,
//     }));

//   const exportName = () => {
//     const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, '');
//     const run = lastRun || { dataset, model: modelType };
//     return `ai-siem-threats-${run.dataset}-${run.model}-${stamp}`;
//   };

//   const exportCsv = () => {
//     const rows = exportRows();
//     if (!rows.length) return;
//     const cols = Object.keys(rows[0]);
//     const text = [cols.map(csvCell).join(','), ...rows.map((r) => cols.map((c) => csvCell(r[c])).join(','))].join('\n');
//     downloadText(`${exportName()}.csv`, text, 'text/csv;charset=utf-8');
//     notify(`Exported ${num(rows.length)} threats as CSV.`);
//   };

//   const exportJson = () => {
//     const rows = exportRows();
//     if (!rows.length) return;
//     downloadText(`${exportName()}.json`, JSON.stringify(rows, null, 2), 'application/json');
//     notify(`Exported ${num(rows.length)} threats as JSON.`);
//   };

//   const handleRowKey = (e, threat) => {
//     if (e.key === 'Enter' || e.key === ' ') {
//       e.preventDefault();
//       setSelectedThreat(threat);
//     }
//   };

//   const busy = loading || comparing;
//   const engineText = {
//     checking: 'Waking up engine...',
//     online: 'Detection engine online',
//     offline: 'Backend offline',
//   }[engine];
//   const sortProps = { sortKey, sortDir, onSort };

//   return (
//     <div className="siem">
//       {/* TOAST */}
//       {toast && (
//         <div className="toast" role="status" aria-live="polite">
//           <span className="toast-dot" />
//           <span>
//             <strong>AI-SIEM:</strong> {toast}
//           </span>
//         </div>
//       )}

//       {/* HEADER */}
//       <header className="siem-header">
//         <div className="brand">
//           <svg className="brand-logo" viewBox="0 0 32 32" aria-hidden="true">
//             <path d="M16 3l11 4v8c0 7-4.6 12.3-11 14C9.6 27.3 5 22 5 15V7z" />
//             <path d="M11 16l3.5 3.5L21 12.5" />
//           </svg>
//           <div>
//             <h1 className="brand-title">AI-SIEM</h1>
//             <p className="brand-tagline">
//               AI-driven Security Information and Event Management for intrusion detection
//             </p>
//           </div>
//         </div>
//         <div className={`engine-status ${busy ? 'is-busy' : `is-${engine}`}`}>
//           <span className="engine-dot" />
//           <span>{busy ? 'Analyzing logs' : engineText}</span>
//           {!busy && engine === 'offline' && (
//             <button type="button" className="link-btn" onClick={checkEngine}>Retry</button>
//           )}
//         </div>
//       </header>

//       {API_URL_MISSING && (
//         <div className="alert-warn" role="alert" style={{ margin: '12px 24px' }}>
//           <strong>API URL not set.</strong> This build was made without VITE_API_URL, so it is calling{' '}
//           {API_HOST}. Set VITE_API_URL on the static site and redeploy with a cleared build cache.
//         </div>
//       )}
//       {engine === 'online' && backendOutdated && (
//         <div className="alert-warn" role="alert" style={{ margin: '12px 24px' }}>
//           <strong>Outdated backend.</strong> The server at {API_HOST} is not running the latest code, so scans
//           may fail with errors such as a missing saved_models file. Redeploy the backend service from the
//           latest commit, then reload this page.
//         </div>
//       )}

//       <main className="layout">
//         {/* LEFT: SCAN CONTROLS */}
//         <section className="panel controls" aria-labelledby="controls-title">
//           <div className="panel-head">
//             <h2 className="panel-title" id="controls-title">Scan setup</h2>
//             <span className="tag">v3.0</span>
//           </div>

//           <form onSubmit={handleScan} className="scan-form">
//             <div>
//               <label className="field-label" htmlFor="dataset">Target dataset</label>
//               <select id="dataset" className="field-input" value={dataset} onChange={(e) => setDataset(e.target.value)}>
//                 {DATASETS.map((d) => (
//                   <option key={d.value} value={d.value}>{d.label}</option>
//                 ))}
//               </select>
//             </div>

//             <div>
//               <label className="field-label" htmlFor="model">Detection model</label>
//               <select id="model" className="field-input" value={modelType} onChange={(e) => setModelType(e.target.value)}>
//                 {MODELS.map((m) => (
//                   <option key={m.value} value={m.value}>{m.label}</option>
//                 ))}
//               </select>
//             </div>

//             <div>
//               <label className="field-label" htmlFor="logs">Security logs (CSV)</label>
//               <div className={`dropzone ${file ? 'has-file' : ''}`}>
//                 <input id="logs" type="file" accept=".csv,text/csv,application/vnd.ms-excel" className="dropzone-input" onChange={handleFile} />
//                 <svg className="dropzone-icon" viewBox="0 0 24 24" aria-hidden="true">
//                   <path d="M12 16V4M7 9l5-5 5 5M4 16v3a1 1 0 001 1h14a1 1 0 001-1v-3" />
//                 </svg>
//                 {file ? (
//                   <>
//                     <span className="dropzone-file">{file.name}</span>
//                     <span className="dropzone-meta">{formatBytes(file.size)}</span>
//                   </>
//                 ) : (
//                   <span>
//                     Drag a CSV log here or <span className="dropzone-link">browse</span>
//                     <span className="dropzone-meta">CSV only, up to {MAX_UPLOAD_MB} MB</span>
//                   </span>
//                 )}
//               </div>
//               {schemaCheck && schemaCheck.dataset === dataset && schemaCheck.missing.length > 0 && (
//                 <div className="alert-warn" role="alert">
//                   <strong>Columns missing.</strong> This file lacks {schemaCheck.missing.length} of the{' '}
//                   {schemaCheck.required} columns the {DATASET_SHORT[dataset]} model needs, such as{' '}
//                   {schemaCheck.missing.slice(0, 3).map((c) => `"${c}"`).join(', ')}. Check the dataset
//                   selection or the file before scanning.
//                 </div>
//               )}
//               {schemaCheck && schemaCheck.dataset === dataset && schemaCheck.missing.length === 0 && (
//                 <p className="field-ok">All {schemaCheck.required} required columns found.</p>
//               )}
//             </div>

//             <button type="submit" disabled={loading} className="scan-btn">
//               {loading && <span className="spinner" aria-hidden="true" />}
//               {loading ? 'Analyzing logs...' : 'Run threat scan'}
//             </button>
//           </form>

//           {loading && (
//             <div className="progress" aria-live="polite">
//               <div className="progress-track">
//                 <span
//                   className={`progress-fill ${uploadPct === 100 ? 'is-indeterminate' : ''}`}
//                   style={uploadPct === 100 ? undefined : { width: `${uploadPct || 0}%` }}
//                 />
//               </div>
//               <div className="progress-label">
//                 <span>{uploadPct === 100 ? 'Model is analyzing the logs' : 'Uploading logs'}</span>
//                 {uploadPct !== 100 && <span>{uploadPct || 0}%</span>}
//               </div>
//             </div>
//           )}

//           {error && (
//             <div className="alert-error" role="alert">
//               <strong>Error:</strong> {error}
//             </div>
//           )}

//           <div className="panel-foot">
//             <span>Endpoint</span>
//             <span>{API_HOST}</span>
//           </div>
//         </section>

//         {/* RIGHT: SUMMARY + TABS */}
//         <div className="results">
//           {result && (
//             <>
//               <div className="stats">
//                 <div className="stat">
//                   <div>
//                     <p className="stat-label">Total packets</p>
//                     <p className="stat-value">{num(result.summary.total_records)}</p>
//                   </div>
//                 </div>
//                 <div className="stat stat--green">
//                   <div>
//                     <p className="stat-label">Normal traffic</p>
//                     <p className="stat-value">{num(result.summary.normal_traffic)}</p>
//                   </div>
//                 </div>
//                 <div className="stat stat--magenta">
//                   <div>
//                     <p className="stat-label">Threats flagged</p>
//                     <p className="stat-value">{num(result.summary.detected_threats)}</p>
//                   </div>
//                   <div
//                     className="ring"
//                     style={{ '--pct': threatRate }}
//                     role="img"
//                     aria-label={`${threatRate.toFixed(1)} percent of records flagged`}
//                   >
//                     <span className="ring-text">{threatRate.toFixed(1)}%</span>
//                   </div>
//                 </div>
//                 {result.summary.elapsed_seconds != null && (
//                   <div className="stat stat--amber">
//                     <div>
//                       <p className="stat-label">Scan time</p>
//                       <p className="stat-value">{result.summary.elapsed_seconds}s</p>
//                     </div>
//                   </div>
//                 )}
//               </div>
//               {lastRun && (
//                 <div className="run-info">
//                   <span className="tag">{DATASET_SHORT[lastRun.dataset]}</span>
//                   <span className="tag">{MODEL_SHORT[lastRun.model]}</span>
//                   <span className="tag">{lastRun.fileName}</span>
//                 </div>
//               )}
//             </>
//           )}

//           <section className={`panel feed ${loading ? 'is-scanning' : ''}`}>
//             <div className="tabs" role="tablist" aria-label="Dashboard views">
//               {TABS.map(([key, label]) => (
//                 <button
//                   key={key}
//                   type="button"
//                   role="tab"
//                   id={`tab-${key}`}
//                   aria-selected={tab === key}
//                   aria-controls={`panel-${key}`}
//                   className="tab"
//                   onClick={() => setTab(key)}
//                 >
//                   {label}
//                 </button>
//               ))}
//             </div>

//             {/* ---------- THREAT FEED ---------- */}
//             {tab === 'feed' && (
//               <div role="tabpanel" id="panel-feed" aria-labelledby="tab-feed">
//                 {!result ? (
//                   <div className="empty">
//                     <strong>{loading ? 'Analyzing your logs...' : 'No scan yet'}</strong>
//                     <span>
//                       {loading
//                         ? 'Detected threats will appear here as soon as the scan finishes.'
//                         : 'Choose a dataset and model, upload a CSV log, then run the threat scan.'}
//                     </span>
//                   </div>
//                 ) : threats.length === 0 ? (
//                   <div className="empty empty--safe">
//                     <strong>No threats detected</strong>
//                     <span>Zero malicious anomalies were found in this batch.</span>
//                   </div>
//                 ) : (
//                   <>
//                     {truncated && (
//                       <div className="banner" role="note">
//                         Showing the {num(result.summary.threats_returned)} highest-scoring threats out of{' '}
//                         {num(result.summary.detected_threats)}. Totals and severity counts cover all of them;
//                         exports include only the rows shown.
//                       </div>
//                     )}
//                     <div className="toolbar">
//                       <div className="toolbar-actions">
//                         <span className="tag tag-hot">{num(sortedThreats.length)} flagged</span>
//                         <input
//                           type="text"
//                           className="search-input"
//                           placeholder="Filter threats..."
//                           aria-label="Filter threats"
//                           value={searchTerm}
//                           onChange={(e) => {
//                             setSearchTerm(e.target.value);
//                             setPage(1);
//                           }}
//                         />
//                         {hasMeta && analytics && (
//                           <div className="seg-group" role="group" aria-label="Filter by severity">
//                             {['all', 'high', 'medium', 'low'].map((level) => (
//                               <button
//                                 key={level}
//                                 type="button"
//                                 className={`seg seg--${level} ${sevFilter === level ? 'is-active' : ''}`}
//                                 aria-pressed={sevFilter === level}
//                                 onClick={() => {
//                                   setSevFilter(level);
//                                   setPage(1);
//                                 }}
//                               >
//                                 {level === 'all' ? 'All' : level}
//                                 <span className="seg-count">
//                                   {level === 'all' ? num(threats.length) : num(analytics.sev[level])}
//                                 </span>
//                               </button>
//                             ))}
//                           </div>
//                         )}
//                       </div>
//                       <div className="toolbar-actions">
//                         <div className="menu-wrap">
//                           <button
//                             type="button"
//                             className="btn-ghost"
//                             aria-expanded={showColMenu}
//                             onClick={() => setShowColMenu((s) => !s)}
//                           >
//                             Columns ({shownCols.length})
//                           </button>
//                           {showColMenu && (
//                             <>
//                               <div className="menu-scrim" onClick={() => setShowColMenu(false)} />
//                               <div className="menu" role="group" aria-label="Choose columns">
//                                 {allCols.map((c) => (
//                                   <label key={c} className="menu-item">
//                                     <input type="checkbox" checked={shownCols.includes(c)} onChange={() => toggleCol(c)} />
//                                     <span>{c}</span>
//                                   </label>
//                                 ))}
//                               </div>
//                             </>
//                           )}
//                         </div>
//                         <button type="button" className="btn-ghost" onClick={exportCsv}>Export CSV</button>
//                         <button type="button" className="btn-ghost" onClick={exportJson}>Export JSON</button>
//                       </div>
//                     </div>

//                     {sortedThreats.length === 0 ? (
//                       <div className="empty">
//                         <strong>No matches</strong>
//                         <span>No threats match your filter. Try a different keyword.</span>
//                       </div>
//                     ) : (
//                       <>
//                         <div className="feed-scroll">
//                           <table className="threat-table">
//                             <thead>
//                               <tr>
//                                 <SortHeader k="@row" label="Row" {...sortProps} />
//                                 {hasMeta ? <SortHeader k="@severity" label="Severity" {...sortProps} /> : <th>Status</th>}
//                                 {hasMeta && <SortHeader k="@score" label="Score" {...sortProps} />}
//                                 {shownCols.map((c) => (
//                                   <SortHeader key={c} k={c} label={c} {...sortProps} />
//                                 ))}
//                                 <th className="col-action">Action</th>
//                               </tr>
//                             </thead>
//                             <tbody>
//                               {pageRows.map((t) => (
//                                 <tr
//                                   key={t.id}
//                                   className="threat-row"
//                                   tabIndex={0}
//                                   onClick={() => setSelectedThreat(t)}
//                                   onKeyDown={(e) => handleRowKey(e, t)}
//                                 >
//                                   <td className="col-index">#{t.id + 1}</td>
//                                   <td><SeverityBadge severity={t.meta?.severity} /></td>
//                                   {hasMeta && (
//                                     <td className="col-score">
//                                       <span className="score">
//                                         <span className="score-bar"><i style={{ width: `${Math.round(t.meta.score * 100)}%` }} /></span>
//                                         {t.meta.score.toFixed(3)}
//                                       </span>
//                                     </td>
//                                   )}
//                                   {shownCols.map((c) => (
//                                     <td key={c} className="col-attr" data-label={c} title={`${c}: ${t.data[c]}`}>
//                                       {t.data[c] === null ? 'null' : String(t.data[c])}
//                                     </td>
//                                   ))}
//                                   <td className="col-action">
//                                     <button
//                                       type="button"
//                                       className="btn-ghost"
//                                       onClick={(e) => {
//                                         e.stopPropagation();
//                                         setSelectedThreat(t);
//                                       }}
//                                     >
//                                       Inspect
//                                     </button>
//                                   </td>
//                                 </tr>
//                               ))}
//                             </tbody>
//                           </table>
//                         </div>

//                         <div className="pager">
//                           <span>
//                             {num(rangeStart)}-{num(rangeEnd)} of {num(sortedThreats.length)}
//                           </span>
//                           <div className="pager-controls">
//                             <label htmlFor="page-size">Rows per page</label>
//                             <select
//                               id="page-size"
//                               className="field-input select-sm"
//                               value={pageSize}
//                               onChange={(e) => {
//                                 setPageSize(Number(e.target.value));
//                                 setPage(1);
//                               }}
//                             >
//                               {PAGE_SIZES.map((s) => (
//                                 <option key={s} value={s}>{s}</option>
//                               ))}
//                             </select>
//                             <button type="button" className="btn-ghost" disabled={safePage <= 1} onClick={() => setPage(safePage - 1)}>
//                               Previous
//                             </button>
//                             <span>Page {safePage} of {pageCount}</span>
//                             <button type="button" className="btn-ghost" disabled={safePage >= pageCount} onClick={() => setPage(safePage + 1)}>
//                               Next
//                             </button>
//                           </div>
//                         </div>
//                       </>
//                     )}
//                   </>
//                 )}
//               </div>
//             )}

//             {/* ---------- ANALYTICS ---------- */}
//             {tab === 'analytics' && (
//               <div role="tabpanel" id="panel-analytics" aria-labelledby="tab-analytics">
//                 {!result ? (
//                   <div className="empty">
//                     <strong>No data to chart</strong>
//                     <span>Run a threat scan to see charts and evaluation metrics.</span>
//                   </div>
//                 ) : (
//                   <div className="analytics">
//                     {truncated && (
//                       <div className="banner card--wide" role="note">
//                         Severity totals and the donut cover all {num(result.summary.detected_threats)} threats.
//                         The value and time charts use the {num(result.summary.threats_returned)} highest-scoring ones.
//                       </div>
//                     )}
//                     <div className="card">
//                       <h3 className="card-title">Normal vs threat traffic</h3>
//                       <div className="donut-wrap">
//                         <div className="donut" style={{ '--p': threatRate }} role="img" aria-label={`${threatRate.toFixed(1)} percent flagged`}>
//                           <div className="donut-center">
//                             <strong>{threatRate.toFixed(1)}%</strong>
//                             <span>flagged</span>
//                           </div>
//                         </div>
//                         <ul className="legend">
//                           <li><i className="dot dot--threat" />Threats: {num(result.summary.detected_threats)}</li>
//                           <li><i className="dot dot--normal" />Normal: {num(result.summary.normal_traffic)}</li>
//                         </ul>
//                       </div>
//                     </div>

//                     {analytics && analytics.hasSev && sevTotals && (
//                       <div className="card">
//                         <h3 className="card-title">Threats by severity</h3>
//                         <BarList
//                           items={[
//                             { label: 'High', value: sevTotals.high, color: 'var(--red)' },
//                             { label: 'Medium', value: sevTotals.medium, color: 'var(--amber)' },
//                             { label: 'Low', value: sevTotals.low, color: 'var(--cyan)' },
//                           ]}
//                         />
//                       </div>
//                     )}

//                     {catCols.length > 0 && (
//                       <div className="card">
//                         <div className="card-head">
//                           <h3 className="card-title">Most common values</h3>
//                           <select
//                             className="field-input select-sm"
//                             aria-label="Column to summarize"
//                             value={activeCat || ''}
//                             onChange={(e) => setCatCol(e.target.value)}
//                           >
//                             {catCols.map((c) => (
//                               <option key={c} value={c}>{c}</option>
//                             ))}
//                           </select>
//                         </div>
//                         <BarList items={topList} />
//                       </div>
//                     )}

//                     {analytics && analytics.timeline && (
//                       <div className="card card--wide">
//                         <h3 className="card-title">Threats over time ({analytics.timeline.col})</h3>
//                         <div className="timeline" role="img" aria-label="Threat count over time">
//                           {analytics.timeline.counts.map((c, i) => (
//                             <span
//                               key={i}
//                               title={`${c} threats`}
//                               style={{ height: `${(c / Math.max(1, ...analytics.timeline.counts)) * 100}%` }}
//                             />
//                           ))}
//                         </div>
//                         <div className="timeline-axis">
//                           <span>{new Date(analytics.timeline.min).toLocaleString()}</span>
//                           <span>{new Date(analytics.timeline.max).toLocaleString()}</span>
//                         </div>
//                       </div>
//                     )}

//                     <div className="card card--wide">
//                       <h3 className="card-title">Detection accuracy</h3>
//                       {result.metrics ? (
//                         <MetricsPanel metrics={result.metrics} />
//                       ) : (
//                         <p className="note">
//                           Add a &quot;label&quot; column to your CSV to see accuracy, precision, recall, F1 and a
//                           confusion matrix for this scan.
//                         </p>
//                       )}
//                     </div>
//                   </div>
//                 )}
//               </div>
//             )}

//             {/* ---------- MODEL COMPARISON ---------- */}
//             {tab === 'compare' && (
//               <div role="tabpanel" id="panel-compare" aria-labelledby="tab-compare">
//                 <div className="toolbar">
//                   <p className="note note--flush">
//                     Runs your uploaded CSV through all eight models on {DATASET_SHORT[dataset]}.
//                     Large files can take a few minutes.
//                   </p>
//                   <button type="button" className="scan-btn scan-btn--inline" disabled={comparing || loading} onClick={handleCompare}>
//                     {comparing && <span className="spinner" aria-hidden="true" />}
//                     {comparing ? 'Comparing models...' : 'Compare all models'}
//                   </button>
//                 </div>
//                 {compareError && (
//                   <div className="alert-error" role="alert">
//                     <strong>Error:</strong> {compareError}
//                   </div>
//                 )}
//                 {compareResult ? (
//                   <CompareTable data={compareResult} />
//                 ) : (
//                   !compareError && (
//                     <div className="empty">
//                       <strong>{comparing ? 'Running every model...' : 'No comparison yet'}</strong>
//                       <span>
//                         {comparing
//                           ? 'Results appear here when all models have finished.'
//                           : 'Upload a CSV, choose a dataset, then compare all models to see where they agree.'}
//                       </span>
//                     </div>
//                   )
//                 )}
//               </div>
//             )}

//             {/* ---------- HISTORY ---------- */}
//             {tab === 'history' && (
//               <div role="tabpanel" id="panel-history" aria-labelledby="tab-history">
//                 {history.length === 0 ? (
//                   <div className="empty">
//                     <strong>No scans yet</strong>
//                     <span>Your last 10 scans from this session will be listed here for comparison.</span>
//                   </div>
//                 ) : (
//                   <>
//                     <div className="toolbar">
//                       <p className="note note--flush">Scan summaries from this session. Results are not stored.</p>
//                       <button type="button" className="btn-ghost" onClick={() => setHistory([])}>Clear history</button>
//                     </div>
//                     <HistoryTable history={history} />
//                   </>
//                 )}
//               </div>
//             )}
//           </section>
//         </div>
//       </main>

//       {/* INSPECT MODAL */}
//       {selectedThreat && (
//         <div className="modal-backdrop" onClick={() => setSelectedThreat(null)}>
//           <div
//             className="modal"
//             role="dialog"
//             aria-modal="true"
//             aria-labelledby="inspector-title"
//             onClick={(e) => e.stopPropagation()}
//           >
//             <div className="modal-head">
//               <h3 className="panel-title" id="inspector-title">Packet telemetry inspector</h3>
//               <button type="button" className="modal-close" aria-label="Close inspector" onClick={() => setSelectedThreat(null)}>
//                 &times;
//               </button>
//             </div>

//             <div className="modal-body">
//               {selectedThreat.meta && (
//                 <>
//                   <div className="inspect-summary">
//                     <SeverityBadge severity={selectedThreat.meta.severity} />
//                     <span>Threat score <strong>{selectedThreat.meta.score.toFixed(3)}</strong></span>
//                     <span>Similarity to normal traffic <strong>{selectedThreat.meta.similarity_to_normal.toFixed(3)}</strong></span>
//                     <span>CSV row <strong>{num(selectedThreat.meta.row)}</strong></span>
//                   </div>
//                   {selectedThreat.meta.unusual_events.length > 0 && (
//                     <div className="inspect-events">
//                       <h4>Most unusual events compared with normal traffic</h4>
//                       <div className="chips">
//                         {selectedThreat.meta.unusual_events.map((ev) => (
//                           <span className="chip" key={ev}>
//                             <span className="chip-val">{ev}</span>
//                           </span>
//                         ))}
//                       </div>
//                       <p>
//                         These event bins show up in this record far more than in the average normal record.
//                         They describe how the record differs from normal traffic, not the model&apos;s internal reasoning.
//                       </p>
//                     </div>
//                   )}
//                 </>
//               )}
//               {Object.entries(selectedThreat.data).map(([key, val]) => (
//                 <div key={key} className="kv-row">
//                   <span className="kv-key">{key}</span>
//                   <span className="kv-val">{val !== null ? String(val) : 'null'}</span>
//                 </div>
//               ))}
//             </div>

//             <div className="modal-foot">
//               <button type="button" className="scan-btn" onClick={() => setSelectedThreat(null)}>
//                 Close inspector
//               </button>
//             </div>
//           </div>
//         </div>
//       )}
//     </div>
//   );
// }



// ///////////////////////V6//////////////////
// import React, { useState, useMemo, useEffect, useCallback } from 'react';
// import axios from 'axios';
// import './App1.css';

// // Always use the local FastAPI backend during `npm run dev`.
// // In a production build, use VITE_API_URL; otherwise fall back to the deployed API.
// const API_URL = (
//   import.meta.env.DEV
//     ? 'http://127.0.0.1:8000'
//     : (import.meta.env.VITE_API_URL || 'https://cybersecurity-ann-api.onrender.com')
// ).trim().replace(/\/+$/, '');

// // Visible in the browser console so you can confirm the exact target being called.
// console.info('[AI-SIEM] API base URL:', API_URL);

// const API_HOST = API_URL.replace(/^https?:\/\//, '');
// const API_URL_MISSING = import.meta.env.PROD && !/^https:\/\//i.test(API_URL);
// const MAX_UPLOAD_MB = Number(import.meta.env.VITE_MAX_UPLOAD_MB || 30);
// const PAGE_SIZES = [10, 25, 50, 100];
// const SEV_RANK = { high: 3, medium: 2, low: 1 };

// const DATASETS = [
//   { value: 'cicids2017', label: 'CICIDS2017 (Network Flows)' },
//   { value: 'nsl_kdd', label: 'NSL-KDD (Signatures)' },
//   { value: 'unsw_nb15', label: 'UNSW-NB15 (Modern Threats)' },
// ];

// const MODELS = [
//   { value: 'fcnn', label: 'FCNN (Deep Neural Net)' },
//   { value: 'cnn', label: '1D-CNN (Spatial Extraction)' },
//   { value: 'lstm', label: 'LSTM (Temporal Sequence)' },
//   { value: 'random_forest', label: 'Random Forest' },
//   { value: 'decision_tree', label: 'Decision Tree' },
//   { value: 'svm', label: 'Support Vector Machine' },
//   { value: 'knn', label: 'K-Nearest Neighbors' },
//   { value: 'naive_bayes', label: 'Naive Bayes' },
// ];

// const DATASET_SHORT = { cicids2017: 'CICIDS2017', nsl_kdd: 'NSL-KDD', unsw_nb15: 'UNSW-NB15' };
// const MODEL_SHORT = {
//   fcnn: 'FCNN', cnn: '1D-CNN', lstm: 'LSTM', random_forest: 'Random Forest',
//   decision_tree: 'Decision Tree', svm: 'SVM', knn: 'KNN', naive_bayes: 'Naive Bayes',
// };
// const TABS = [
//   ['feed', 'Threat feed'],
//   ['analytics', 'Analytics'],
//   ['compare', 'Model comparison'],
//   ['history', 'Scan history'],
// ];

// /* ---------- helpers ---------- */
// const num = (n) => Number(n ?? 0).toLocaleString();

// const formatBytes = (b) =>
//   b < 1024 * 1024 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1024 / 1024).toFixed(1)} MB`;

// const isNil = (v) => v === null || v === undefined || v === '';

// function compareValues(a, b) {
//   if (isNil(a) || isNil(b)) return isNil(a) === isNil(b) ? 0 : isNil(a) ? -1 : 1;
//   const x = Number(a);
//   const y = Number(b);
//   if (!Number.isNaN(x) && !Number.isNaN(y)) return x - y;
//   return String(a).localeCompare(String(b));
// }

// function csvCell(v) {
//   if (v === null || v === undefined) return '';
//   let s = String(v);
//   // Log text can be attacker-controlled: stop spreadsheets from running it as a formula
//   if (typeof v === 'string' && /^[=+\-@]/.test(v) && Number.isNaN(Number(v))) s = `'${s}`;
//   return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
// }

// function downloadText(filename, text, mime) {
//   const url = URL.createObjectURL(new Blob([text], { type: mime }));
//   const a = document.createElement('a');
//   a.href = url;
//   a.download = filename;
//   document.body.appendChild(a);
//   a.click();
//   a.remove();
//   URL.revokeObjectURL(url);
// }

// function toTimestamp(v) {
//   if (isNil(v)) return NaN;
//   if (typeof v === 'number') return v >= 1e11 ? v : v >= 1e9 ? v * 1000 : NaN; // epoch ms / s
//   return Date.parse(String(v));
// }

// function buildTimeline(threats, cols, bins = 24) {
//   for (const col of cols.filter((c) => /time|date|stamp/i.test(c))) {
//     const stamps = [];
//     for (const t of threats) {
//       const ts = toTimestamp(t.data[col]);
//       if (!Number.isNaN(ts)) stamps.push(ts);
//     }
//     if (stamps.length < 2 || stamps.length < threats.length * 0.8) continue;
//     let min = Infinity;
//     let max = -Infinity;
//     for (const ts of stamps) {
//       if (ts < min) min = ts;
//       if (ts > max) max = ts;
//     }
//     if (min === max) continue;
//     const counts = new Array(bins).fill(0);
//     for (const ts of stamps) {
//       counts[Math.min(bins - 1, Math.floor(((ts - min) / (max - min)) * bins))] += 1;
//     }
//     return { col, min, max, counts };
//   }
//   return null;
// }

// function findCategoricalCols(threats, cols) {
//   const sample = threats.slice(0, 5000);
//   return cols.filter((c) => {
//     if (c === 'predicted_status') return false;
//     const seen = new Set();
//     for (const t of sample) seen.add(String(t.data[c]));
//     if (sample.length > 1 && seen.size < 2) return false; // a constant column says nothing
//     if (sample.length >= 3 && seen.size === sample.length) return false; // looks like an ID
//     return seen.size <= 25 || seen.size <= sample.length * 0.5; // includes repeated ports and IPs
//   });
// }

// function parseCsvLine(line) {
//   const out = [];
//   let cur = '';
//   let quoted = false;
//   for (let i = 0; i < line.length; i += 1) {
//     const ch = line[i];
//     if (quoted) {
//       if (ch === '"') {
//         if (line[i + 1] === '"') {
//           cur += '"';
//           i += 1;
//         } else quoted = false;
//       } else cur += ch;
//     } else if (ch === '"') quoted = true;
//     else if (ch === ',') {
//       out.push(cur);
//       cur = '';
//     } else cur += ch;
//   }
//   out.push(cur);
//   return out;
// }

// async function readCsvHeader(file) {
//   const text = await file.slice(0, 256 * 1024).text();
//   return parseCsvLine(text.replace(/^\uFEFF/, '').split(/\r?\n/)[0]).map((c) => c.trim());
// }

// function errorMessage(err) {
//   const detail = err.response?.data?.detail;
//   if (typeof detail === 'string') return detail;
//   if (err.response?.status === 413) return 'The file is too large for the server.';
//   if (err.response) return 'The server rejected this request. Check the dataset, model and CSV file.';
//   if (err.code === 'ECONNABORTED') return 'The request timed out. The server may be starting up, so try again in a minute.';
//   return `Could not reach the backend at ${API_HOST}. If it is on a free plan it may still be waking up, so wait a minute and retry.`;
// }

// function topCounts(threats, col, n = 8) {
//   const m = new Map();
//   threats.forEach((t) => {
//     const k = String(t.data[col]);
//     m.set(k, (m.get(k) || 0) + 1);
//   });
//   return [...m.entries()]
//     .sort((a, b) => b[1] - a[1])
//     .slice(0, n)
//     .map(([label, value]) => ({ label, value }));
// }

// /* ---------- small presentational pieces ---------- */
// function SeverityBadge({ severity }) {
//   if (!severity) return <span className="badge-threat">Threat detected</span>;
//   return <span className={`sev sev--${severity}`}>{severity}</span>;
// }

// function SortHeader({ k, label, sortKey, sortDir, onSort }) {
//   const active = sortKey === k;
//   return (
//     <th aria-sort={active ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}>
//       <button type="button" className="th-btn" onClick={() => onSort(k)}>
//         <span>{label}</span>
//         <span className="th-arrow" aria-hidden="true">
//           {active ? (sortDir === 'asc' ? '▲' : '▼') : '↕'}
//         </span>
//       </button>
//     </th>
//   );
// }

// function BarList({ items }) {
//   const max = Math.max(1, ...items.map((i) => i.value));
//   return (
//     <ul className="bars">
//       {items.map((i) => (
//         <li key={i.label}>
//           <span className="bar-label" title={i.label}>{i.label}</span>
//           <span className="bar-track">
//             <span
//               className="bar-fill"
//               style={{ width: `${(i.value / max) * 100}%`, ...(i.color ? { '--bar': i.color } : {}) }}
//             />
//           </span>
//           <span className="bar-value">{num(i.value)}</span>
//         </li>
//       ))}
//     </ul>
//   );
// }

// function MetricsPanel({ metrics }) {
//   const pct = (v) => `${(v * 100).toFixed(2)}%`;
//   const cm = metrics.confusion_matrix;
//   return (
//     <>
//       <div className="metric-grid">
//         {[['Accuracy', metrics.accuracy], ['Precision', metrics.precision], ['Recall', metrics.recall], ['F1 score', metrics.f1]].map(
//           ([label, v]) => (
//             <div className="metric" key={label}>
//               <span className="metric-label">{label}</span>
//               <strong className="metric-value">{pct(v)}</strong>
//             </div>
//           )
//         )}
//       </div>
//       <div className="cm" role="group" aria-label="Confusion matrix">
//         <span />
//         <span className="cm-head">Predicted normal</span>
//         <span className="cm-head">Predicted attack</span>
//         <span className="cm-head">Actual normal</span>
//         <span className="cm-cell cm-cell--ok">{num(cm.tn)}<small>true negatives</small></span>
//         <span className="cm-cell cm-cell--bad">{num(cm.fp)}<small>false alarms</small></span>
//         <span className="cm-head">Actual attack</span>
//         <span className="cm-cell cm-cell--bad">{num(cm.fn)}<small>missed attacks</small></span>
//         <span className="cm-cell cm-cell--ok">{num(cm.tp)}<small>true positives</small></span>
//       </div>
//       <p className="note">
//         Calculated on {num(metrics.labelled_records)} rows using the &quot;{metrics.label_column}&quot; column.
//         Values other than 0, normal or benign count as attacks.
//       </p>
//     </>
//   );
// }

// function CompareTable({ data }) {
//   const ag = data.agreement;
//   const hasF1 = data.models.some((m) => m.metrics);
//   return (
//     <>
//       <div className="run-info">
//         <span className="tag">{DATASET_SHORT[data.dataset] || data.dataset}</span>
//         <span className="tag">{data.file}</span>
//         <span className="tag">{num(data.total_records)} records</span>
//       </div>
//       {ag && (
//         <div className="agree">
//           <div className="agree-bar" role="img" aria-label="How many records the models agree on">
//             <span className="agree-seg agree-seg--threat" style={{ flexGrow: ag.unanimous_threat }} />
//             <span className="agree-seg agree-seg--split" style={{ flexGrow: ag.split }} />
//             <span className="agree-seg agree-seg--normal" style={{ flexGrow: ag.unanimous_normal }} />
//           </div>
//           <ul className="agree-legend">
//             <li><i className="dot dot--threat" />All {ag.models_compared} flag a threat: {num(ag.unanimous_threat)}</li>
//             <li><i className="dot dot--split" />Models disagree: {num(ag.split)}</li>
//             <li><i className="dot dot--normal" />All see normal: {num(ag.unanimous_normal)}</li>
//           </ul>
//         </div>
//       )}
//       <div className="table-wrap">
//         <table className="data-table">
//           <thead>
//             <tr>
//               <th>Model</th>
//               <th className="is-num">Threats</th>
//               <th className="is-num">Threat rate</th>
//               <th className="is-num">Time</th>
//               {hasF1 && <th className="is-num">F1 score</th>}
//               <th className="is-num">Agrees with majority</th>
//             </tr>
//           </thead>
//           <tbody>
//             {data.models.map((m) =>
//               m.status === 'ok' ? (
//                 <tr key={m.model}>
//                   <td>{MODEL_SHORT[m.model] || m.model}</td>
//                   <td className="is-num">{num(m.threats)}</td>
//                   <td className="is-num">{m.threat_rate}%</td>
//                   <td className="is-num">{m.seconds}s</td>
//                   {hasF1 && <td className="is-num">{m.metrics ? `${(m.metrics.f1 * 100).toFixed(2)}%` : '-'}</td>}
//                   <td className="is-num">{m.agrees_with_majority != null ? `${m.agrees_with_majority}%` : '-'}</td>
//                 </tr>
//               ) : (
//                 <tr key={m.model}>
//                   <td>{MODEL_SHORT[m.model] || m.model}</td>
//                   <td className="is-error" colSpan={hasF1 ? 5 : 4}>Could not run: {m.detail}</td>
//                 </tr>
//               )
//             )}
//           </tbody>
//         </table>
//       </div>
//     </>
//   );
// }

// function HistoryTable({ history }) {
//   return (
//     <div className="table-wrap">
//       <table className="data-table">
//         <thead>
//           <tr>
//             <th>Time</th>
//             <th>Dataset</th>
//             <th>Model</th>
//             <th>File</th>
//             <th className="is-num">Records</th>
//             <th className="is-num">Threats</th>
//             <th className="is-num">Rate</th>
//           </tr>
//         </thead>
//         <tbody>
//           {history.map((h) => (
//             <tr key={h.id}>
//               <td>{h.at.toLocaleTimeString()}</td>
//               <td>{DATASET_SHORT[h.dataset]}</td>
//               <td>{MODEL_SHORT[h.model]}</td>
//               <td className="cell-file" title={h.fileName}>{h.fileName}</td>
//               <td className="is-num">{num(h.total)}</td>
//               <td className="is-num">{num(h.threats)}</td>
//               <td className="is-num">{h.rate.toFixed(1)}%</td>
//             </tr>
//           ))}
//         </tbody>
//       </table>
//     </div>
//   );
// }

// /* ---------- main app ---------- */
// export default function App() {
//   const [dataset, setDataset] = useState('cicids2017');
//   const [modelType, setModelType] = useState('fcnn');
//   const [file, setFile] = useState(null);
//   const [loading, setLoading] = useState(false);
//   const [result, setResult] = useState(null);
//   const [lastRun, setLastRun] = useState(null);
//   const [error, setError] = useState(null);
//   const [selectedThreat, setSelectedThreat] = useState(null);
//   const [searchTerm, setSearchTerm] = useState('');
//   const [toast, setToast] = useState(null);
//   const [engine, setEngine] = useState('checking');
//   const [tab, setTab] = useState('feed');
//   const [sortKey, setSortKey] = useState('@score');
//   const [sortDir, setSortDir] = useState('desc');
//   const [page, setPage] = useState(1);
//   const [pageSize, setPageSize] = useState(25);
//   const [visibleCols, setVisibleCols] = useState(null);
//   const [showColMenu, setShowColMenu] = useState(false);
//   const [catCol, setCatCol] = useState(null);
//   const [compareResult, setCompareResult] = useState(null);
//   const [comparing, setComparing] = useState(false);
//   const [compareError, setCompareError] = useState(null);
//   const [history, setHistory] = useState([]);
//   const [sevFilter, setSevFilter] = useState('all');
//   const [schemaCheck, setSchemaCheck] = useState(null);
//   const [backendOutdated, setBackendOutdated] = useState(false);

//   const notify = (msg) => {
//     setToast(msg);
//     setTimeout(() => setToast(null), 3500);
//   };

//   // Real backend status. The long timeout covers free-tier cold starts (30-60 s).
//   const checkEngine = useCallback(() => {
//     setEngine('checking');
//     axios
//       .get(`${API_URL}/health`, { timeout: 70000 })
//       .then(() => {
//         setEngine('online');
//         // Only the current backend answers "/" with this service name; older ones return 404
//         axios
//           .get(`${API_URL}/`, { timeout: 15000 })
//           .then((r) => setBackendOutdated(r.data?.service !== 'AI-SIEM API'))
//           .catch(() => setBackendOutdated(true));
//       })
//       .catch((err) => setEngine(err.response ? 'online' : 'offline'));
//   }, []);

//   useEffect(() => {
//     checkEngine();
//   }, [checkEngine]);

//   // Escape closes the inspector and the column menu
//   useEffect(() => {
//     if (!selectedThreat && !showColMenu) return undefined;
//     const onKey = (e) => {
//       if (e.key === 'Escape') {
//         setSelectedThreat(null);
//         setShowColMenu(false);
//       }
//     };
//     window.addEventListener('keydown', onKey);
//     return () => window.removeEventListener('keydown', onKey);
//   }, [selectedThreat, showColMenu]);

//   // Compare the CSV header with the columns the chosen dataset's model needs
//   useEffect(() => {
//     if (!file) {
//       setSchemaCheck(null);
//       return undefined;
//     }
//     let cancelled = false;
//     (async () => {
//       try {
//         const [{ data }, header] = await Promise.all([
//           axios.get(`${API_URL}/schema/${dataset}`, { timeout: 90000 }),
//           readCsvHeader(file),
//         ]);
//         if (cancelled) return;
//         const have = new Set(header);
//         setSchemaCheck({
//           dataset,
//           required: data.required_columns.length,
//           missing: data.required_columns.filter((c) => !have.has(c)),
//         });
//       } catch {
//         if (!cancelled) setSchemaCheck(null); // older backend or unreadable file: skip the check
//       }
//     })();
//     return () => {
//       cancelled = true;
//     };
//   }, [file, dataset]);

//   const handleFile = (e) => {
//     const f = e.target.files[0];
//     if (!f) return;
//     if (!f.name.toLowerCase().endsWith('.csv')) {
//       setError('Only .csv files are supported. Export your security logs as CSV and try again.');
//       return;
//     }
//     if (f.size > MAX_UPLOAD_MB * 1024 * 1024) {
//       setError(`This file is ${formatBytes(f.size)}. The upload limit is ${MAX_UPLOAD_MB} MB.`);
//       return;
//     }
//     setError(null);
//     setFile(f);
//     setCompareResult(null);
//     setCompareError(null);
//   };

//   const handleScan = async (e) => {
//     e.preventDefault();
//     if (!file) {
//       setError('Please upload a valid security log CSV file.');
//       return;
//     }

//     setLoading(true);
//     setError(null);
//     setResult(null);
//     setSelectedThreat(null);

//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('model_type', modelType);
//     formData.append('file', file);

//     try {
//       // Do not attach onUploadProgress here. Some browsers trigger a CORS
//       // preflight for upload progress listeners; diagnose/favor mobile compatibility.
//       const response = await axios.post(`${API_URL}/predict`, formData, {
//         timeout: 600000,
//       });
//       const data = response.data;
//       const hasScores = Array.isArray(data.threat_meta) && data.threat_meta.length > 0;

//       setResult(data);
//       setSearchTerm('');
//       setSevFilter('all');
//       setPage(1);
//       setVisibleCols(null);
//       setCatCol(null);
//       setSortKey(hasScores ? '@score' : '@row');
//       setSortDir(hasScores ? 'desc' : 'asc');
//       setLastRun({ dataset, model: modelType, fileName: file.name });
//       setHistory((h) =>
//         [
//           {
//             id: Date.now(),
//             at: new Date(),
//             dataset,
//             model: modelType,
//             fileName: file.name,
//             total: data.summary.total_records,
//             threats: data.summary.detected_threats,
//             rate: data.summary.total_records > 0
//               ? (data.summary.detected_threats / data.summary.total_records) * 100
//               : 0,
//           },
//           ...h,
//         ].slice(0, 10)
//       );
//       setEngine('online');
//       notify('Threat telemetry scan completed successfully.');
//     } catch (error) {
//       console.error("Prediction request failed:", error);
//       console.error("Request URL:", error.config?.url || `${API_URL}/predict`);
//       console.error("HTTP status:", error.response?.status);
//       console.error("Server response:", error.response?.data);
//       console.error("Error message:", error.message);

//       setError(
//         error.response
//           ? `Backend returned HTTP ${error.response.status}: ${typeof error.response.data?.detail === 'string' ? error.response.data.detail : JSON.stringify(error.response.data || {})}`
//           : `Connection failed: ${error.message}. Request URL: ${error.config?.url || `${API_URL}/predict`}`
//       );
//       if (!error.response) setEngine('offline');
//     } finally {
//       setLoading(false);
//     }
//   };

//   const handleCompare = async () => {
//     if (!file) {
//       setCompareError('Upload a CSV log first, then run the comparison.');
//       return;
//     }
//     setComparing(true);
//     setCompareError(null);

//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('file', file);

//     try {
//       const response = await axios.post(`${API_URL}/compare`, formData, {
//         timeout: 1200000,
//       });
//       setCompareResult({ ...response.data, file: file.name });
//       notify('Model comparison completed.');
//     } catch (error) {
//       console.error("Model comparison request failed:", error);
//       console.error("Request URL:", error.config?.url || `${API_URL}/compare`);
//       console.error("HTTP status:", error.response?.status);
//       console.error("Server response:", error.response?.data);
//       console.error("Error message:", error.message);
//       setCompareError(
//         error.response
//           ? `Backend returned HTTP ${error.response.status}: ${typeof error.response.data?.detail === 'string' ? error.response.data.detail : JSON.stringify(error.response.data || {})}`
//           : `Connection failed: ${error.message}. Request URL: ${error.config?.url || `${API_URL}/compare`}`
//       );
//     } finally {
//       setComparing(false);
//     }
//   };

//   /* ----- derived data ----- */
//   const threats = useMemo(() => {
//     if (!result || !result.threat_details) return [];
//     const meta = result.threat_meta || [];
//     return result.threat_details.map((data, id) => ({ id, data, meta: meta[id] || null }));
//   }, [result]);

//   const hasMeta = threats.length > 0 && threats[0].meta !== null;
//   const allCols = useMemo(() => (threats.length ? Object.keys(threats[0].data) : []), [threats]);
//   const defaultCols = useMemo(
//     () => allCols.filter((c) => c !== 'predicted_status').slice(0, 3),
//     [allCols]
//   );
//   const shownCols = visibleCols ? allCols.filter((c) => visibleCols.includes(c)) : defaultCols;

//   const filteredThreats = useMemo(() => {
//     const q = searchTerm.trim().toLowerCase();
//     return threats.filter((t) => {
//       if (sevFilter !== 'all' && t.meta?.severity !== sevFilter) return false;
//       if (!q) return true;
//       return (
//         Object.values(t.data).some((val) => String(val).toLowerCase().includes(q)) ||
//         Boolean(t.meta && t.meta.severity.includes(q))
//       );
//     });
//   }, [threats, searchTerm, sevFilter]);

//   const sortedThreats = useMemo(() => {
//     const dir = sortDir === 'asc' ? 1 : -1;
//     return [...filteredThreats].sort((a, b) => {
//       let r;
//       if (sortKey === '@row') r = a.id - b.id;
//       else if (sortKey === '@score') r = compareValues(a.meta?.score, b.meta?.score);
//       else if (sortKey === '@severity') {
//         r = (SEV_RANK[a.meta?.severity] || 0) - (SEV_RANK[b.meta?.severity] || 0)
//           || compareValues(a.meta?.score, b.meta?.score);
//       } else r = compareValues(a.data[sortKey], b.data[sortKey]);
//       return r * dir;
//     });
//   }, [filteredThreats, sortKey, sortDir]);

//   const pageCount = Math.max(1, Math.ceil(sortedThreats.length / pageSize));
//   const safePage = Math.min(page, pageCount);
//   const pageRows = sortedThreats.slice((safePage - 1) * pageSize, safePage * pageSize);
//   const rangeStart = sortedThreats.length ? (safePage - 1) * pageSize + 1 : 0;
//   const rangeEnd = Math.min(safePage * pageSize, sortedThreats.length);

//   const threatRate = useMemo(() => {
//     if (!result || !result.summary) return 0;
//     const total = Number(result.summary.total_records);
//     const flagged = Number(result.summary.detected_threats);
//     return total > 0 ? Math.min(100, (flagged / total) * 100) : 0;
//   }, [result]);

//   const analytics = useMemo(() => {
//     if (!threats.length) return null;
//     const sev = { high: 0, medium: 0, low: 0 };
//     threats.forEach((t) => {
//       if (t.meta && t.meta.severity in sev) sev[t.meta.severity] += 1;
//     });
//     return {
//       sev,
//       hasSev: sev.high + sev.medium + sev.low > 0,
//       catCols: findCategoricalCols(threats, allCols),
//       timeline: buildTimeline(threats, allCols),
//     };
//   }, [threats, allCols]);

//   const truncated = Boolean(result?.summary?.threats_truncated);
//   const sevTotals = result?.summary?.severity_counts || (analytics ? analytics.sev : null);
//   const catCols = analytics ? analytics.catCols : [];
//   const activeCat =
//     catCol && catCols.includes(catCol)
//       ? catCol
//       : catCols.find((c) => /attack|cat|proto|service|label|port|\bip\b|addr/i.test(c)) || catCols[0] || null;
//   const topList = useMemo(() => (activeCat ? topCounts(threats, activeCat) : []), [threats, activeCat]);

//   /* ----- handlers ----- */
//   const onSort = (key) => {
//     setPage(1);
//     if (key === sortKey) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
//     else {
//       setSortKey(key);
//       setSortDir(key === '@score' || key === '@severity' ? 'desc' : 'asc');
//     }
//   };

//   const toggleCol = (c) =>
//     setVisibleCols((cur) => {
//       const base = cur || defaultCols;
//       return base.includes(c) ? base.filter((x) => x !== c) : [...base, c];
//     });

//   const exportRows = () =>
//     sortedThreats.map(({ id, data, meta }) => ({
//       row: id + 1,
//       ...(meta ? { severity: meta.severity, threat_score: meta.score } : {}),
//       ...data,
//     }));

//   const exportName = () => {
//     const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, '');
//     const run = lastRun || { dataset, model: modelType };
//     return `ai-siem-threats-${run.dataset}-${run.model}-${stamp}`;
//   };

//   const exportCsv = () => {
//     const rows = exportRows();
//     if (!rows.length) return;
//     const cols = Object.keys(rows[0]);
//     const text = [cols.map(csvCell).join(','), ...rows.map((r) => cols.map((c) => csvCell(r[c])).join(','))].join('\n');
//     downloadText(`${exportName()}.csv`, text, 'text/csv;charset=utf-8');
//     notify(`Exported ${num(rows.length)} threats as CSV.`);
//   };

//   const exportJson = () => {
//     const rows = exportRows();
//     if (!rows.length) return;
//     downloadText(`${exportName()}.json`, JSON.stringify(rows, null, 2), 'application/json');
//     notify(`Exported ${num(rows.length)} threats as JSON.`);
//   };

//   const handleRowKey = (e, threat) => {
//     if (e.key === 'Enter' || e.key === ' ') {
//       e.preventDefault();
//       setSelectedThreat(threat);
//     }
//   };

//   const busy = loading || comparing;
//   const engineText = {
//     checking: 'Waking up engine...',
//     online: 'Detection engine online',
//     offline: 'Backend offline',
//   }[engine];
//   const sortProps = { sortKey, sortDir, onSort };

//   return (
//     <div className="siem">
//       {/* TOAST */}
//       {toast && (
//         <div className="toast" role="status" aria-live="polite">
//           <span className="toast-dot" />
//           <span>
//             <strong>AI-SIEM:</strong> {toast}
//           </span>
//         </div>
//       )}

//       {/* HEADER */}
//       <header className="siem-header">
//         <div className="brand">
//           <svg className="brand-logo" viewBox="0 0 32 32" aria-hidden="true">
//             <path d="M16 3l11 4v8c0 7-4.6 12.3-11 14C9.6 27.3 5 22 5 15V7z" />
//             <path d="M11 16l3.5 3.5L21 12.5" />
//           </svg>
//           <div>
//             <h1 className="brand-title">AI-SIEM</h1>
//             <p className="brand-tagline">
//               AI-driven Security Information and Event Management for intrusion detection
//             </p>
//           </div>
//         </div>
//         <div className={`engine-status ${busy ? 'is-busy' : `is-${engine}`}`}>
//           <span className="engine-dot" />
//           <span>{busy ? 'Analyzing logs' : engineText}</span>
//           {!busy && engine === 'offline' && (
//             <button type="button" className="link-btn" onClick={checkEngine}>Retry</button>
//           )}
//         </div>
//       </header>

//       {API_URL_MISSING && (
//         <div className="alert-warn" role="alert" style={{ margin: '12px 24px' }}>
//           <strong>API URL not set.</strong> This build was made without VITE_API_URL, so it is calling{' '}
//           {API_HOST}. Set VITE_API_URL on the static site and redeploy with a cleared build cache.
//         </div>
//       )}
//       {engine === 'online' && backendOutdated && (
//         <div className="alert-warn" role="alert" style={{ margin: '12px 24px' }}>
//           <strong>Outdated backend.</strong> The server at {API_HOST} is not running the latest code, so scans
//           may fail with errors such as a missing saved_models file. Redeploy the backend service from the
//           latest commit, then reload this page.
//         </div>
//       )}

//       <main className="layout">
//         {/* LEFT: SCAN CONTROLS */}
//         <section className="panel controls" aria-labelledby="controls-title">
//           <div className="panel-head">
//             <h2 className="panel-title" id="controls-title">Scan setup</h2>
//             <span className="tag">v3.0</span>
//           </div>

//           <form onSubmit={handleScan} className="scan-form">
//             <div>
//               <label className="field-label" htmlFor="dataset">Target dataset</label>
//               <select id="dataset" className="field-input" value={dataset} onChange={(e) => setDataset(e.target.value)}>
//                 {DATASETS.map((d) => (
//                   <option key={d.value} value={d.value}>{d.label}</option>
//                 ))}
//               </select>
//             </div>

//             <div>
//               <label className="field-label" htmlFor="model">Detection model</label>
//               <select id="model" className="field-input" value={modelType} onChange={(e) => setModelType(e.target.value)}>
//                 {MODELS.map((m) => (
//                   <option key={m.value} value={m.value}>{m.label}</option>
//                 ))}
//               </select>
//             </div>

//             <div>
//               <label className="field-label" htmlFor="logs">Security logs (CSV)</label>
//               <div className={`dropzone ${file ? 'has-file' : ''}`}>
//                 <input id="logs" type="file" accept=".csv,text/csv,application/vnd.ms-excel" className="dropzone-input" onChange={handleFile} />
//                 <svg className="dropzone-icon" viewBox="0 0 24 24" aria-hidden="true">
//                   <path d="M12 16V4M7 9l5-5 5 5M4 16v3a1 1 0 001 1h14a1 1 0 001-1v-3" />
//                 </svg>
//                 {file ? (
//                   <>
//                     <span className="dropzone-file">{file.name}</span>
//                     <span className="dropzone-meta">{formatBytes(file.size)}</span>
//                   </>
//                 ) : (
//                   <span>
//                     Drag a CSV log here or <span className="dropzone-link">browse</span>
//                     <span className="dropzone-meta">CSV only, up to {MAX_UPLOAD_MB} MB</span>
//                   </span>
//                 )}
//               </div>
//               {schemaCheck && schemaCheck.dataset === dataset && schemaCheck.missing.length > 0 && (
//                 <div className="alert-warn" role="alert">
//                   <strong>Columns missing.</strong> This file lacks {schemaCheck.missing.length} of the{' '}
//                   {schemaCheck.required} columns the {DATASET_SHORT[dataset]} model needs, such as{' '}
//                   {schemaCheck.missing.slice(0, 3).map((c) => `"${c}"`).join(', ')}. Check the dataset
//                   selection or the file before scanning.
//                 </div>
//               )}
//               {schemaCheck && schemaCheck.dataset === dataset && schemaCheck.missing.length === 0 && (
//                 <p className="field-ok">All {schemaCheck.required} required columns found.</p>
//               )}
//             </div>

//             <button type="submit" disabled={loading} className="scan-btn">
//               {loading && <span className="spinner" aria-hidden="true" />}
//               {loading ? 'Analyzing logs...' : 'Run threat scan'}
//             </button>
//           </form>

//           {loading && (
//             <div className="progress" aria-live="polite">
//               <div className="progress-track">
//                 <span className="progress-fill is-indeterminate" />
//               </div>
//               <div className="progress-label">
//                 <span>Uploading CSV and analyzing logs…</span>
//               </div>
//             </div>
//           )}

//           {error && (
//             <div className="alert-error" role="alert">
//               <strong>Error:</strong> {error}
//             </div>
//           )}

//           <div className="panel-foot">
//             <span>Endpoint</span>
//             <span>{API_HOST}</span>
//           </div>
//         </section>

//         {/* RIGHT: SUMMARY + TABS */}
//         <div className="results">
//           {result && (
//             <>
//               <div className="stats">
//                 <div className="stat">
//                   <div>
//                     <p className="stat-label">Total packets</p>
//                     <p className="stat-value">{num(result.summary.total_records)}</p>
//                   </div>
//                 </div>
//                 <div className="stat stat--green">
//                   <div>
//                     <p className="stat-label">Normal traffic</p>
//                     <p className="stat-value">{num(result.summary.normal_traffic)}</p>
//                   </div>
//                 </div>
//                 <div className="stat stat--magenta">
//                   <div>
//                     <p className="stat-label">Threats flagged</p>
//                     <p className="stat-value">{num(result.summary.detected_threats)}</p>
//                   </div>
//                   <div
//                     className="ring"
//                     style={{ '--pct': threatRate }}
//                     role="img"
//                     aria-label={`${threatRate.toFixed(1)} percent of records flagged`}
//                   >
//                     <span className="ring-text">{threatRate.toFixed(1)}%</span>
//                   </div>
//                 </div>
//                 {result.summary.elapsed_seconds != null && (
//                   <div className="stat stat--amber">
//                     <div>
//                       <p className="stat-label">Scan time</p>
//                       <p className="stat-value">{result.summary.elapsed_seconds}s</p>
//                     </div>
//                   </div>
//                 )}
//               </div>
//               {lastRun && (
//                 <div className="run-info">
//                   <span className="tag">{DATASET_SHORT[lastRun.dataset]}</span>
//                   <span className="tag">{MODEL_SHORT[lastRun.model]}</span>
//                   <span className="tag">{lastRun.fileName}</span>
//                 </div>
//               )}
//             </>
//           )}

//           <section className={`panel feed ${loading ? 'is-scanning' : ''}`}>
//             <div className="tabs" role="tablist" aria-label="Dashboard views">
//               {TABS.map(([key, label]) => (
//                 <button
//                   key={key}
//                   type="button"
//                   role="tab"
//                   id={`tab-${key}`}
//                   aria-selected={tab === key}
//                   aria-controls={`panel-${key}`}
//                   className="tab"
//                   onClick={() => setTab(key)}
//                 >
//                   {label}
//                 </button>
//               ))}
//             </div>

//             {/* ---------- THREAT FEED ---------- */}
//             {tab === 'feed' && (
//               <div role="tabpanel" id="panel-feed" aria-labelledby="tab-feed">
//                 {!result ? (
//                   <div className="empty">
//                     <strong>{loading ? 'Analyzing your logs...' : 'No scan yet'}</strong>
//                     <span>
//                       {loading
//                         ? 'Detected threats will appear here as soon as the scan finishes.'
//                         : 'Choose a dataset and model, upload a CSV log, then run the threat scan.'}
//                     </span>
//                   </div>
//                 ) : threats.length === 0 ? (
//                   <div className="empty empty--safe">
//                     <strong>No threats detected</strong>
//                     <span>Zero malicious anomalies were found in this batch.</span>
//                   </div>
//                 ) : (
//                   <>
//                     {truncated && (
//                       <div className="banner" role="note">
//                         Showing the {num(result.summary.threats_returned)} highest-scoring threats out of{' '}
//                         {num(result.summary.detected_threats)}. Totals and severity counts cover all of them;
//                         exports include only the rows shown.
//                       </div>
//                     )}
//                     <div className="toolbar">
//                       <div className="toolbar-actions">
//                         <span className="tag tag-hot">{num(sortedThreats.length)} flagged</span>
//                         <input
//                           type="text"
//                           className="search-input"
//                           placeholder="Filter threats..."
//                           aria-label="Filter threats"
//                           value={searchTerm}
//                           onChange={(e) => {
//                             setSearchTerm(e.target.value);
//                             setPage(1);
//                           }}
//                         />
//                         {hasMeta && analytics && (
//                           <div className="seg-group" role="group" aria-label="Filter by severity">
//                             {['all', 'high', 'medium', 'low'].map((level) => (
//                               <button
//                                 key={level}
//                                 type="button"
//                                 className={`seg seg--${level} ${sevFilter === level ? 'is-active' : ''}`}
//                                 aria-pressed={sevFilter === level}
//                                 onClick={() => {
//                                   setSevFilter(level);
//                                   setPage(1);
//                                 }}
//                               >
//                                 {level === 'all' ? 'All' : level}
//                                 <span className="seg-count">
//                                   {level === 'all' ? num(threats.length) : num(analytics.sev[level])}
//                                 </span>
//                               </button>
//                             ))}
//                           </div>
//                         )}
//                       </div>
//                       <div className="toolbar-actions">
//                         <div className="menu-wrap">
//                           <button
//                             type="button"
//                             className="btn-ghost"
//                             aria-expanded={showColMenu}
//                             onClick={() => setShowColMenu((s) => !s)}
//                           >
//                             Columns ({shownCols.length})
//                           </button>
//                           {showColMenu && (
//                             <>
//                               <div className="menu-scrim" onClick={() => setShowColMenu(false)} />
//                               <div className="menu" role="group" aria-label="Choose columns">
//                                 {allCols.map((c) => (
//                                   <label key={c} className="menu-item">
//                                     <input type="checkbox" checked={shownCols.includes(c)} onChange={() => toggleCol(c)} />
//                                     <span>{c}</span>
//                                   </label>
//                                 ))}
//                               </div>
//                             </>
//                           )}
//                         </div>
//                         <button type="button" className="btn-ghost" onClick={exportCsv}>Export CSV</button>
//                         <button type="button" className="btn-ghost" onClick={exportJson}>Export JSON</button>
//                       </div>
//                     </div>

//                     {sortedThreats.length === 0 ? (
//                       <div className="empty">
//                         <strong>No matches</strong>
//                         <span>No threats match your filter. Try a different keyword.</span>
//                       </div>
//                     ) : (
//                       <>
//                         <div className="feed-scroll">
//                           <table className="threat-table">
//                             <thead>
//                               <tr>
//                                 <SortHeader k="@row" label="Row" {...sortProps} />
//                                 {hasMeta ? <SortHeader k="@severity" label="Severity" {...sortProps} /> : <th>Status</th>}
//                                 {hasMeta && <SortHeader k="@score" label="Score" {...sortProps} />}
//                                 {shownCols.map((c) => (
//                                   <SortHeader key={c} k={c} label={c} {...sortProps} />
//                                 ))}
//                                 <th className="col-action">Action</th>
//                               </tr>
//                             </thead>
//                             <tbody>
//                               {pageRows.map((t) => (
//                                 <tr
//                                   key={t.id}
//                                   className="threat-row"
//                                   tabIndex={0}
//                                   onClick={() => setSelectedThreat(t)}
//                                   onKeyDown={(e) => handleRowKey(e, t)}
//                                 >
//                                   <td className="col-index">#{t.id + 1}</td>
//                                   <td><SeverityBadge severity={t.meta?.severity} /></td>
//                                   {hasMeta && (
//                                     <td className="col-score">
//                                       <span className="score">
//                                         <span className="score-bar"><i style={{ width: `${Math.round(t.meta.score * 100)}%` }} /></span>
//                                         {t.meta.score.toFixed(3)}
//                                       </span>
//                                     </td>
//                                   )}
//                                   {shownCols.map((c) => (
//                                     <td key={c} className="col-attr" data-label={c} title={`${c}: ${t.data[c]}`}>
//                                       {t.data[c] === null ? 'null' : String(t.data[c])}
//                                     </td>
//                                   ))}
//                                   <td className="col-action">
//                                     <button
//                                       type="button"
//                                       className="btn-ghost"
//                                       onClick={(e) => {
//                                         e.stopPropagation();
//                                         setSelectedThreat(t);
//                                       }}
//                                     >
//                                       Inspect
//                                     </button>
//                                   </td>
//                                 </tr>
//                               ))}
//                             </tbody>
//                           </table>
//                         </div>

//                         <div className="pager">
//                           <span>
//                             {num(rangeStart)}-{num(rangeEnd)} of {num(sortedThreats.length)}
//                           </span>
//                           <div className="pager-controls">
//                             <label htmlFor="page-size">Rows per page</label>
//                             <select
//                               id="page-size"
//                               className="field-input select-sm"
//                               value={pageSize}
//                               onChange={(e) => {
//                                 setPageSize(Number(e.target.value));
//                                 setPage(1);
//                               }}
//                             >
//                               {PAGE_SIZES.map((s) => (
//                                 <option key={s} value={s}>{s}</option>
//                               ))}
//                             </select>
//                             <button type="button" className="btn-ghost" disabled={safePage <= 1} onClick={() => setPage(safePage - 1)}>
//                               Previous
//                             </button>
//                             <span>Page {safePage} of {pageCount}</span>
//                             <button type="button" className="btn-ghost" disabled={safePage >= pageCount} onClick={() => setPage(safePage + 1)}>
//                               Next
//                             </button>
//                           </div>
//                         </div>
//                       </>
//                     )}
//                   </>
//                 )}
//               </div>
//             )}

//             {/* ---------- ANALYTICS ---------- */}
//             {tab === 'analytics' && (
//               <div role="tabpanel" id="panel-analytics" aria-labelledby="tab-analytics">
//                 {!result ? (
//                   <div className="empty">
//                     <strong>No data to chart</strong>
//                     <span>Run a threat scan to see charts and evaluation metrics.</span>
//                   </div>
//                 ) : (
//                   <div className="analytics">
//                     {truncated && (
//                       <div className="banner card--wide" role="note">
//                         Severity totals and the donut cover all {num(result.summary.detected_threats)} threats.
//                         The value and time charts use the {num(result.summary.threats_returned)} highest-scoring ones.
//                       </div>
//                     )}
//                     <div className="card">
//                       <h3 className="card-title">Normal vs threat traffic</h3>
//                       <div className="donut-wrap">
//                         <div className="donut" style={{ '--p': threatRate }} role="img" aria-label={`${threatRate.toFixed(1)} percent flagged`}>
//                           <div className="donut-center">
//                             <strong>{threatRate.toFixed(1)}%</strong>
//                             <span>flagged</span>
//                           </div>
//                         </div>
//                         <ul className="legend">
//                           <li><i className="dot dot--threat" />Threats: {num(result.summary.detected_threats)}</li>
//                           <li><i className="dot dot--normal" />Normal: {num(result.summary.normal_traffic)}</li>
//                         </ul>
//                       </div>
//                     </div>

//                     {analytics && analytics.hasSev && sevTotals && (
//                       <div className="card">
//                         <h3 className="card-title">Threats by severity</h3>
//                         <BarList
//                           items={[
//                             { label: 'High', value: sevTotals.high, color: 'var(--red)' },
//                             { label: 'Medium', value: sevTotals.medium, color: 'var(--amber)' },
//                             { label: 'Low', value: sevTotals.low, color: 'var(--cyan)' },
//                           ]}
//                         />
//                       </div>
//                     )}

//                     {catCols.length > 0 && (
//                       <div className="card">
//                         <div className="card-head">
//                           <h3 className="card-title">Most common values</h3>
//                           <select
//                             className="field-input select-sm"
//                             aria-label="Column to summarize"
//                             value={activeCat || ''}
//                             onChange={(e) => setCatCol(e.target.value)}
//                           >
//                             {catCols.map((c) => (
//                               <option key={c} value={c}>{c}</option>
//                             ))}
//                           </select>
//                         </div>
//                         <BarList items={topList} />
//                       </div>
//                     )}

//                     {analytics && analytics.timeline && (
//                       <div className="card card--wide">
//                         <h3 className="card-title">Threats over time ({analytics.timeline.col})</h3>
//                         <div className="timeline" role="img" aria-label="Threat count over time">
//                           {analytics.timeline.counts.map((c, i) => (
//                             <span
//                               key={i}
//                               title={`${c} threats`}
//                               style={{ height: `${(c / Math.max(1, ...analytics.timeline.counts)) * 100}%` }}
//                             />
//                           ))}
//                         </div>
//                         <div className="timeline-axis">
//                           <span>{new Date(analytics.timeline.min).toLocaleString()}</span>
//                           <span>{new Date(analytics.timeline.max).toLocaleString()}</span>
//                         </div>
//                       </div>
//                     )}

//                     <div className="card card--wide">
//                       <h3 className="card-title">Detection accuracy</h3>
//                       {result.metrics ? (
//                         <MetricsPanel metrics={result.metrics} />
//                       ) : (
//                         <p className="note">
//                           Add a &quot;label&quot; column to your CSV to see accuracy, precision, recall, F1 and a
//                           confusion matrix for this scan.
//                         </p>
//                       )}
//                     </div>
//                   </div>
//                 )}
//               </div>
//             )}

//             {/* ---------- MODEL COMPARISON ---------- */}
//             {tab === 'compare' && (
//               <div role="tabpanel" id="panel-compare" aria-labelledby="tab-compare">
//                 <div className="toolbar">
//                   <p className="note note--flush">
//                     Runs your uploaded CSV through all eight models on {DATASET_SHORT[dataset]}.
//                     Large files can take a few minutes.
//                   </p>
//                   <button type="button" className="scan-btn scan-btn--inline" disabled={comparing || loading} onClick={handleCompare}>
//                     {comparing && <span className="spinner" aria-hidden="true" />}
//                     {comparing ? 'Comparing models...' : 'Compare all models'}
//                   </button>
//                 </div>
//                 {compareError && (
//                   <div className="alert-error" role="alert">
//                     <strong>Error:</strong> {compareError}
//                   </div>
//                 )}
//                 {compareResult ? (
//                   <CompareTable data={compareResult} />
//                 ) : (
//                   !compareError && (
//                     <div className="empty">
//                       <strong>{comparing ? 'Running every model...' : 'No comparison yet'}</strong>
//                       <span>
//                         {comparing
//                           ? 'Results appear here when all models have finished.'
//                           : 'Upload a CSV, choose a dataset, then compare all models to see where they agree.'}
//                       </span>
//                     </div>
//                   )
//                 )}
//               </div>
//             )}

//             {/* ---------- HISTORY ---------- */}
//             {tab === 'history' && (
//               <div role="tabpanel" id="panel-history" aria-labelledby="tab-history">
//                 {history.length === 0 ? (
//                   <div className="empty">
//                     <strong>No scans yet</strong>
//                     <span>Your last 10 scans from this session will be listed here for comparison.</span>
//                   </div>
//                 ) : (
//                   <>
//                     <div className="toolbar">
//                       <p className="note note--flush">Scan summaries from this session. Results are not stored.</p>
//                       <button type="button" className="btn-ghost" onClick={() => setHistory([])}>Clear history</button>
//                     </div>
//                     <HistoryTable history={history} />
//                   </>
//                 )}
//               </div>
//             )}
//           </section>
//         </div>
//       </main>

//       {/* INSPECT MODAL */}
//       {selectedThreat && (
//         <div className="modal-backdrop" onClick={() => setSelectedThreat(null)}>
//           <div
//             className="modal"
//             role="dialog"
//             aria-modal="true"
//             aria-labelledby="inspector-title"
//             onClick={(e) => e.stopPropagation()}
//           >
//             <div className="modal-head">
//               <h3 className="panel-title" id="inspector-title">Packet telemetry inspector</h3>
//               <button type="button" className="modal-close" aria-label="Close inspector" onClick={() => setSelectedThreat(null)}>
//                 &times;
//               </button>
//             </div>

//             <div className="modal-body">
//               {selectedThreat.meta && (
//                 <>
//                   <div className="inspect-summary">
//                     <SeverityBadge severity={selectedThreat.meta.severity} />
//                     <span>Threat score <strong>{selectedThreat.meta.score.toFixed(3)}</strong></span>
//                     <span>Similarity to normal traffic <strong>{selectedThreat.meta.similarity_to_normal.toFixed(3)}</strong></span>
//                     <span>CSV row <strong>{num(selectedThreat.meta.row)}</strong></span>
//                   </div>
//                   {selectedThreat.meta.unusual_events.length > 0 && (
//                     <div className="inspect-events">
//                       <h4>Most unusual events compared with normal traffic</h4>
//                       <div className="chips">
//                         {selectedThreat.meta.unusual_events.map((ev) => (
//                           <span className="chip" key={ev}>
//                             <span className="chip-val">{ev}</span>
//                           </span>
//                         ))}
//                       </div>
//                       <p>
//                         These event bins show up in this record far more than in the average normal record.
//                         They describe how the record differs from normal traffic, not the model&apos;s internal reasoning.
//                       </p>
//                     </div>
//                   )}
//                 </>
//               )}
//               {Object.entries(selectedThreat.data).map(([key, val]) => (
//                 <div key={key} className="kv-row">
//                   <span className="kv-key">{key}</span>
//                   <span className="kv-val">{val !== null ? String(val) : 'null'}</span>
//                 </div>
//               ))}
//             </div>

//             <div className="modal-foot">
//               <button type="button" className="scan-btn" onClick={() => setSelectedThreat(null)}>
//                 Close inspector
//               </button>
//             </div>
//           </div>
//         </div>
//       )}
//     </div>
//   );
// }


// //////updatedV2
// import React, { useState, useMemo, useEffect, useCallback } from 'react';
// import axios from 'axios';
// import './App1.css';

// // Always use the local FastAPI backend during `npm run dev`.
// // In a production build, use VITE_API_URL; otherwise fall back to the deployed API.
// const API_URL = (
//   import.meta.env.DEV
//     ? 'http://127.0.0.1:8000'
//     : (import.meta.env.VITE_API_URL || 'https://cybersecurity-ann-api.onrender.com')
// ).trim().replace(/\/+$/, '');

// // Visible in the browser console so you can confirm the exact target being called.
// console.info('[AI-SIEM] API base URL:', API_URL);

// const API_HOST = API_URL.replace(/^https?:\/\//, '');
// const API_URL_MISSING = import.meta.env.PROD && !/^https:\/\//i.test(API_URL);
// const MAX_UPLOAD_MB = Number(import.meta.env.VITE_MAX_UPLOAD_MB || 30);
// const PAGE_SIZES = [10, 25, 50, 100];
// const SEV_RANK = { high: 3, medium: 2, low: 1 };

// const DATASETS = [
//   { value: 'cicids2017', label: 'CICIDS2017 (Network Flows)' },
//   { value: 'nsl_kdd', label: 'NSL-KDD (Signatures)' },
//   { value: 'unsw_nb15', label: 'UNSW-NB15 (Modern Threats)' },
// ];

// const MODELS = [
//   { value: 'fcnn', label: 'FCNN (Deep Neural Net)' },
//   { value: 'cnn', label: '1D-CNN (Spatial Extraction)' },
//   { value: 'lstm', label: 'LSTM (Temporal Sequence)' },
//   { value: 'random_forest', label: 'Random Forest' },
//   { value: 'decision_tree', label: 'Decision Tree' },
//   { value: 'svm', label: 'Support Vector Machine' },
//   { value: 'knn', label: 'K-Nearest Neighbors' },
//   { value: 'naive_bayes', label: 'Naive Bayes' },
// ];

// const DATASET_SHORT = { cicids2017: 'CICIDS2017', nsl_kdd: 'NSL-KDD', unsw_nb15: 'UNSW-NB15' };
// const MODEL_SHORT = {
//   fcnn: 'FCNN', cnn: '1D-CNN', lstm: 'LSTM', random_forest: 'Random Forest',
//   decision_tree: 'Decision Tree', svm: 'SVM', knn: 'KNN', naive_bayes: 'Naive Bayes',
// };
// const TABS = [
//   ['feed', 'Threat feed'],
//   ['analytics', 'Analytics'],
//   ['compare', 'Model comparison'],
//   ['architecture', 'Architecture & contributions'],
//   ['alerts', 'Alert queue'],
//   ['history', 'Scan history'],
// ];

// /* ---------- helpers ---------- */
// const num = (n) => Number(n ?? 0).toLocaleString();

// const formatBytes = (b) =>
//   b < 1024 * 1024 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1024 / 1024).toFixed(1)} MB`;

// const isNil = (v) => v === null || v === undefined || v === '';

// function compareValues(a, b) {
//   if (isNil(a) || isNil(b)) return isNil(a) === isNil(b) ? 0 : isNil(a) ? -1 : 1;
//   const x = Number(a);
//   const y = Number(b);
//   if (!Number.isNaN(x) && !Number.isNaN(y)) return x - y;
//   return String(a).localeCompare(String(b));
// }

// function csvCell(v) {
//   if (v === null || v === undefined) return '';
//   let s = String(v);
//   // Log text can be attacker-controlled: stop spreadsheets from running it as a formula
//   if (typeof v === 'string' && /^[=+\-@]/.test(v) && Number.isNaN(Number(v))) s = `'${s}`;
//   return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
// }

// function downloadText(filename, text, mime) {
//   const url = URL.createObjectURL(new Blob([text], { type: mime }));
//   const a = document.createElement('a');
//   a.href = url;
//   a.download = filename;
//   document.body.appendChild(a);
//   a.click();
//   a.remove();
//   URL.revokeObjectURL(url);
// }

// function toTimestamp(v) {
//   if (isNil(v)) return NaN;
//   if (typeof v === 'number') return v >= 1e11 ? v : v >= 1e9 ? v * 1000 : NaN; // epoch ms / s
//   return Date.parse(String(v));
// }

// function buildTimeline(threats, cols, bins = 24) {
//   for (const col of cols.filter((c) => /time|date|stamp/i.test(c))) {
//     const stamps = [];
//     for (const t of threats) {
//       const ts = toTimestamp(t.data[col]);
//       if (!Number.isNaN(ts)) stamps.push(ts);
//     }
//     if (stamps.length < 2 || stamps.length < threats.length * 0.8) continue;
//     let min = Infinity;
//     let max = -Infinity;
//     for (const ts of stamps) {
//       if (ts < min) min = ts;
//       if (ts > max) max = ts;
//     }
//     if (min === max) continue;
//     const counts = new Array(bins).fill(0);
//     for (const ts of stamps) {
//       counts[Math.min(bins - 1, Math.floor(((ts - min) / (max - min)) * bins))] += 1;
//     }
//     return { col, min, max, counts };
//   }
//   return null;
// }

// function findCategoricalCols(threats, cols) {
//   const sample = threats.slice(0, 5000);
//   return cols.filter((c) => {
//     if (c === 'predicted_status') return false;
//     const seen = new Set();
//     for (const t of sample) seen.add(String(t.data[c]));
//     if (sample.length > 1 && seen.size < 2) return false; // a constant column says nothing
//     if (sample.length >= 3 && seen.size === sample.length) return false; // looks like an ID
//     return seen.size <= 25 || seen.size <= sample.length * 0.5; // includes repeated ports and IPs
//   });
// }

// function parseCsvLine(line) {
//   const out = [];
//   let cur = '';
//   let quoted = false;
//   for (let i = 0; i < line.length; i += 1) {
//     const ch = line[i];
//     if (quoted) {
//       if (ch === '"') {
//         if (line[i + 1] === '"') {
//           cur += '"';
//           i += 1;
//         } else quoted = false;
//       } else cur += ch;
//     } else if (ch === '"') quoted = true;
//     else if (ch === ',') {
//       out.push(cur);
//       cur = '';
//     } else cur += ch;
//   }
//   out.push(cur);
//   return out;
// }

// // Parse a full CSV document, including commas/newlines inside quoted cells.
// // This is used only when the user explicitly exports the complete scan result.
// function parseCsvDocument(text) {
//   const rows = [];
//   let row = [];
//   let field = '';
//   let quoted = false;
//   const source = String(text).replace(/^\uFEFF/, '');
//   for (let i = 0; i < source.length; i += 1) {
//     const ch = source[i];
//     if (quoted) {
//       if (ch === '"' && source[i + 1] === '"') {
//         field += '"';
//         i += 1;
//       } else if (ch === '"') quoted = false;
//       else field += ch;
//     } else if (ch === '"') quoted = true;
//     else if (ch === ',') {
//       row.push(field);
//       field = '';
//     } else if (ch === '\n') {
//       row.push(field.replace(/\r$/, ''));
//       if (row.some((value) => value !== '')) rows.push(row);
//       row = [];
//       field = '';
//     } else field += ch;
//   }
//   row.push(field.replace(/\r$/, ''));
//   if (row.some((value) => value !== '')) rows.push(row);
//   return rows;
// }

// async function readCsvHeader(file) {
//   const text = await file.slice(0, 256 * 1024).text();
//   return parseCsvLine(text.replace(/^\uFEFF/, '').split(/\r?\n/)[0]).map((c) => c.trim());
// }

// function errorMessage(err) {
//   const detail = err.response?.data?.detail;
//   if (typeof detail === 'string') return detail;
//   if (err.response?.status === 413) return 'The file is too large for the server.';
//   if (err.response) return 'The server rejected this request. Check the dataset, model and CSV file.';
//   if (err.code === 'ECONNABORTED') return 'The request timed out. The server may be starting up, so try again in a minute.';
//   return `Could not reach the backend at ${API_HOST}. If it is on a free plan it may still be waking up, so wait a minute and retry.`;
// }

// function topCounts(threats, col, n = 8) {
//   const m = new Map();
//   threats.forEach((t) => {
//     const k = String(t.data[col]);
//     m.set(k, (m.get(k) || 0) + 1);
//   });
//   return [...m.entries()]
//     .sort((a, b) => b[1] - a[1])
//     .slice(0, n)
//     .map(([label, value]) => ({ label, value }));
// }

// /* ---------- small presentational pieces ---------- */
// function SeverityBadge({ severity }) {
//   if (!severity) return <span className="badge-threat">Threat detected</span>;
//   return <span className={`sev sev--${severity}`}>{severity}</span>;
// }

// function SortHeader({ k, label, sortKey, sortDir, onSort }) {
//   const active = sortKey === k;
//   return (
//     <th aria-sort={active ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}>
//       <button type="button" className="th-btn" onClick={() => onSort(k)}>
//         <span>{label}</span>
//         <span className="th-arrow" aria-hidden="true">
//           {active ? (sortDir === 'asc' ? '▲' : '▼') : '↕'}
//         </span>
//       </button>
//     </th>
//   );
// }

// function BarList({ items }) {
//   const max = Math.max(1, ...items.map((i) => i.value));
//   return (
//     <ul className="bars">
//       {items.map((i) => (
//         <li key={i.label}>
//           <span className="bar-label" title={i.label}>{i.label}</span>
//           <span className="bar-track">
//             <span
//               className="bar-fill"
//               style={{ width: `${(i.value / max) * 100}%`, ...(i.color ? { '--bar': i.color } : {}) }}
//             />
//           </span>
//           <span className="bar-value">{num(i.value)}</span>
//         </li>
//       ))}
//     </ul>
//   );
// }

// function MetricsPanel({ metrics }) {
//   const pct = (value) => (value == null ? 'N/A' : `${(Number(value) * 100).toFixed(2)}%`);
//   const cm = metrics.confusion_matrix || { tn: 0, fp: 0, fn: 0, tp: 0 };
//   const values = [
//     ['Accuracy', metrics.accuracy],
//     ['Precision', metrics.precision],
//     ['Recall / TPR', metrics.tpr ?? metrics.recall],
//     ['F1 score', metrics.f1],
//     ['False positive rate', metrics.fpr],
//     ['Specificity', metrics.specificity],
//     ['Balanced accuracy', metrics.balanced_accuracy],
//     ['ROC-AUC', metrics.roc_auc],
//     ['PR-AUC', metrics.pr_auc],
//     ['MCC', metrics.mcc],
//   ];
//   return (
//     <>
//       <div className="metric-grid">
//         {values.map(([label, value]) => (
//           <div className="metric" key={label}>
//             <span className="metric-label">{label}</span>
//             <strong className="metric-value">{label === 'MCC' && value != null ? Number(value).toFixed(3) : pct(value)}</strong>
//           </div>
//         ))}
//       </div>
//       <div className="cm" role="group" aria-label="Confusion matrix">
//         <span />
//         <span className="cm-head">Predicted normal</span>
//         <span className="cm-head">Predicted attack</span>
//         <span className="cm-head">Actual normal</span>
//         <span className="cm-cell cm-cell--ok">{num(cm.tn)}<small>true negatives</small></span>
//         <span className="cm-cell cm-cell--bad">{num(cm.fp)}<small>false alarms</small></span>
//         <span className="cm-head">Actual attack</span>
//         <span className="cm-cell cm-cell--bad">{num(cm.fn)}<small>missed attacks</small></span>
//         <span className="cm-cell cm-cell--ok">{num(cm.tp)}<small>true positives</small></span>
//       </div>
//       <p className="note">
//         Calculated on {num(metrics.labelled_records)} labelled rows using the &quot;{metrics.label_column}&quot; column.
//         ROC-AUC and PR-AUC require both classes and a usable continuous model score. MCC ranges from -1 to +1.
//       </p>
//     </>
//   );
// }

// function CompareTable({ data }) {
//   const ag = data.agreement;
//   const consensus = data.consensus;
//   const hasMetrics = data.models.some((model) => model.metrics);
//   return (
//     <>
//       <div className="run-info">
//         <span className="tag">{DATASET_SHORT[data.dataset] || data.dataset}</span>
//         <span className="tag">{data.file}</span>
//         <span className="tag">{num(data.total_records)} records</span>
//       </div>
//       {consensus && (
//         <section className="consensus-panel">
//           <div className="card-head">
//             <div>
//               <h3 className="card-title">AI consensus detection</h3>
//               <p className="note note--flush">Majority vote from successfully executed models. Tied votes are marked for review.</p>
//             </div>
//             <span className="tag tag-hot">{consensus.models_compared} models</span>
//           </div>
//           <div className="consensus-grid">
//             <div className="consensus-stat"><span>Consensus threats</span><strong>{num(consensus.threats)}</strong></div>
//             <div className="consensus-stat"><span>Consensus normal</span><strong>{num(consensus.normal)}</strong></div>
//             <div className="consensus-stat"><span>Split / review</span><strong>{num(consensus.records_requiring_review)}</strong></div>
//             <div className="consensus-stat"><span>Tied votes</span><strong>{num(consensus.tie_records)}</strong></div>
//             <div className="consensus-stat"><span>Majority agreement</span><strong>{consensus.average_majority_agreement_pct}%</strong></div>
//           </div>
//           {consensus.metrics_excluding_ties && (
//             <div className="consensus-metrics">
//               <span>Consensus F1: <strong>{(consensus.metrics_excluding_ties.f1 * 100).toFixed(2)}%</strong></span>
//               <span>Consensus FPR: <strong>{(consensus.metrics_excluding_ties.fpr * 100).toFixed(2)}%</strong></span>
//               <span>Evaluated rows (ties excluded): <strong>{num(consensus.metrics_excluding_ties.labelled_records)}</strong></span>
//             </div>
//           )}
//         </section>
//       )}
//       {ag && (
//         <div className="agree">
//           <div className="agree-bar" role="img" aria-label="How many records the models agree on">
//             <span className="agree-seg agree-seg--threat" style={{ flexGrow: ag.unanimous_threat }} />
//             <span className="agree-seg agree-seg--split" style={{ flexGrow: ag.split }} />
//             <span className="agree-seg agree-seg--normal" style={{ flexGrow: ag.unanimous_normal }} />
//           </div>
//           <ul className="agree-legend">
//             <li><i className="dot dot--threat" />All models flag threat: {num(ag.unanimous_threat)}</li>
//             <li><i className="dot dot--split" />Models disagree: {num(ag.split)}</li>
//             <li><i className="dot dot--normal" />All models see normal: {num(ag.unanimous_normal)}</li>
//           </ul>
//           <p className="note">Average majority agreement: {ag.average_majority_agreement_pct}%</p>
//         </div>
//       )}
//       <div className="table-wrap">
//         <table className="data-table">
//           <thead>
//             <tr>
//               <th>Model</th><th className="is-num">Threats</th><th className="is-num">Threat rate</th>
//               <th className="is-num">Time</th>{hasMetrics && <th className="is-num">F1</th>}
//               {hasMetrics && <th className="is-num">FPR</th>}
//               <th className="is-num">Agreement (non-ties)</th>
//             </tr>
//           </thead>
//           <tbody>
//             {data.models.map((model) => model.status === 'ok' ? (
//               <tr key={model.model}>
//                 <td>{MODEL_SHORT[model.model] || model.model}</td>
//                 <td className="is-num">{num(model.threats)}</td>
//                 <td className="is-num">{model.threat_rate}%</td>
//                 <td className="is-num">{model.seconds}s</td>
//                 {hasMetrics && <td className="is-num">{model.metrics ? `${(model.metrics.f1 * 100).toFixed(2)}%` : 'N/A'}</td>}
//                 {hasMetrics && <td className="is-num">{model.metrics?.fpr != null ? `${(model.metrics.fpr * 100).toFixed(2)}%` : 'N/A'}</td>}
//                 <td className="is-num">{model.agrees_with_majority != null ? `${model.agrees_with_majority}%` : 'N/A'}</td>
//               </tr>
//             ) : (
//               <tr key={model.model}><td>{MODEL_SHORT[model.model] || model.model}</td><td className="is-error" colSpan={hasMetrics ? 6 : 4}>Could not run: {model.detail}</td></tr>
//             ))}
//           </tbody>
//         </table>
//       </div>
//       {data.review_records?.length > 0 && (
//         <div className="review-list">
//           <h3 className="card-title">Records requiring review (sample)</h3>
//           <p className="note">Showing up to {num(data.review_records.length)} non-unanimous records, ordered by closest vote split.</p>
//           <div className="table-wrap">
//             <table className="data-table">
//               <thead><tr><th>CSV row</th><th>Attack votes</th><th>Normal votes</th><th>Agreement</th><th>Consensus</th></tr></thead>
//               <tbody>{data.review_records.map((item) => (
//                 <tr key={item.row}>
//                   <td>#{item.row}</td><td className="is-num">{item.attack_votes}</td>
//                   <td className="is-num">{item.normal_votes}</td><td className="is-num">{item.agreement_pct}%</td>
//                   <td><span className={`status-pill status-pill--${item.decision}`}>{item.decision}</span></td>
//                 </tr>
//               ))}</tbody>
//             </table>
//           </div>
//         </div>
//       )}
//     </>
//   );
// }

// function HistoryTable({ history }) {
//   return (
//     <div className="table-wrap">
//       <table className="data-table">
//         <thead><tr><th>Time</th><th>Dataset</th><th>Model</th><th>File</th><th className="is-num">Records</th><th className="is-num">Threats</th><th className="is-num">Threat rate</th><th className="is-num">Time</th></tr></thead>
//         <tbody>{history.map((item) => {
//           const total = Number(item.total_records ?? item.total ?? 0);
//           const threats = Number(item.detected_threats ?? item.threats ?? 0);
//           const rate = total ? (100 * threats / total) : 0;
//           const created = item.created_at ? new Date(item.created_at) : (item.at ? new Date(item.at) : null);
//           return (
//             <tr key={item.id}>
//               <td>{created && !Number.isNaN(created.getTime()) ? created.toLocaleString() : '—'}</td>
//               <td>{DATASET_SHORT[item.dataset] || item.dataset}</td>
//               <td>{MODEL_SHORT[item.model] || item.model}</td>
//               <td className="cell-file" title={item.filename || item.fileName}>{item.filename || item.fileName || '—'}</td>
//               <td className="is-num">{num(total)}</td><td className="is-num">{num(threats)}</td>
//               <td className="is-num">{rate.toFixed(1)}%</td><td className="is-num">{Number(item.elapsed_seconds || 0).toFixed(2)}s</td>
//             </tr>
//           );
//         })}</tbody>
//       </table>
//     </div>
//   );
// }

// function AlertsTable({ alerts, onStatusChange, statusBusyId, onInspect }) {
//   if (!alerts.length) return <div className="empty"><strong>No stored alerts</strong><span>Run a scan to create persistent alert records.</span></div>;
//   return (
//     <div className="table-wrap">
//       <table className="data-table">
//         <thead><tr><th>Alert</th><th>Time</th><th>Dataset / model</th><th>CSV row</th><th>Severity</th><th className="is-num">Score</th><th>Source IP</th><th>Destination IP</th><th>Status</th><th>Update</th><th>Inspect</th></tr></thead>
//         <tbody>{alerts.map((alert) => (
//           <tr key={alert.id}>
//             <td>#{alert.id}</td><td>{new Date(alert.created_at).toLocaleString()}</td>
//             <td>{DATASET_SHORT[alert.dataset] || alert.dataset} / {MODEL_SHORT[alert.model] || alert.model}</td>
//             <td>#{alert.row_number}</td><td><span className={`sev sev--${alert.severity}`}>{alert.severity}</span></td>
//             <td className="is-num">{Number(alert.model_score).toFixed(3)}</td>
//             <td>{alert.source_ip || '—'}</td><td>{alert.destination_ip || '—'}</td>
//             <td><span className={`status-pill status-pill--${alert.status}`}>{alert.status}</span></td>
//             <td>
//               <select className="field-input select-sm" value={alert.status} disabled={statusBusyId === alert.id} onChange={(event) => onStatusChange(alert.id, event.target.value)} aria-label={`Update alert ${alert.id} status`}>
//                 <option value="new">New</option><option value="reviewed">Reviewed</option><option value="resolved">Resolved</option>
//               </select>
//             </td>
//             <td><button type="button" className="btn-ghost" onClick={() => onInspect(alert)}>Inspect</button></td>
//           </tr>
//         ))}</tbody>
//       </table>
//     </div>
//   );
// }

// /* ---------- main app ---------- */
// export default function App() {
//   const [dataset, setDataset] = useState('cicids2017');
//   const [modelType, setModelType] = useState('fcnn');
//   const [file, setFile] = useState(null);
//   const [loading, setLoading] = useState(false);
//   const [result, setResult] = useState(null);
//   const [lastRun, setLastRun] = useState(null);
//   const [error, setError] = useState(null);
//   const [selectedThreat, setSelectedThreat] = useState(null);
//   const [searchTerm, setSearchTerm] = useState('');
//   const [toast, setToast] = useState(null);
//   const [engine, setEngine] = useState('checking');
//   const [tab, setTab] = useState('feed');
//   const [sortKey, setSortKey] = useState('@score');
//   const [sortDir, setSortDir] = useState('desc');
//   const [page, setPage] = useState(1);
//   const [pageSize, setPageSize] = useState(25);
//   const [visibleCols, setVisibleCols] = useState(null);
//   const [showColMenu, setShowColMenu] = useState(false);
//   const [catCol, setCatCol] = useState(null);
//   const [compareResult, setCompareResult] = useState(null);
//   const [comparing, setComparing] = useState(false);
//   const [compareError, setCompareError] = useState(null);
//   const [history, setHistory] = useState([]);
//   const [alerts, setAlerts] = useState([]);
//   const [alertsLoading, setAlertsLoading] = useState(false);
//   const [statusBusyId, setStatusBusyId] = useState(null);
//   const [alertStatusFilter, setAlertStatusFilter] = useState('all');
//   const [profile, setProfile] = useState(null);
//   const [profileLoading, setProfileLoading] = useState(false);
//   const [sevFilter, setSevFilter] = useState('all');
//   const [schemaCheck, setSchemaCheck] = useState(null);
//   const [backendOutdated, setBackendOutdated] = useState(false);

//   const notify = (msg) => {
//     setToast(msg);
//     setTimeout(() => setToast(null), 3500);
//   };

//   // Real backend status. The long timeout covers free-tier cold starts (30-60 s).
//   const checkEngine = useCallback(() => {
//     setEngine('checking');
//     axios
//       .get(`${API_URL}/health`, { timeout: 70000 })
//       .then(() => {
//         setEngine('online');
//         // Only the current backend answers "/" with this service name; older ones return 404
//         axios
//           .get(`${API_URL}/`, { timeout: 15000 })
//           .then((r) => setBackendOutdated(!String(r.data?.version || '').startsWith('4.')))
//           .catch(() => setBackendOutdated(true));
//       })
//       .catch((err) => setEngine(err.response ? 'online' : 'offline'));
//   }, []);

//   const refreshHistory = useCallback(async () => {
//     try {
//       const response = await axios.get(`${API_URL}/history?limit=50`, { timeout: 30000 });
//       setHistory(response.data.items || []);
//     } catch (err) {
//       console.warn('[AI-SIEM] Could not load persistent scan history:', err.message);
//     }
//   }, []);

//   const refreshAlerts = useCallback(async () => {
//     setAlertsLoading(true);
//     try {
//       const response = await axios.get(`${API_URL}/alerts?limit=250`, { timeout: 30000 });
//       setAlerts(response.data.items || []);
//     } catch (err) {
//       console.warn('[AI-SIEM] Could not load persistent alerts:', err.message);
//     } finally {
//       setAlertsLoading(false);
//     }
//   }, []);

//   useEffect(() => {
//     checkEngine();
//     refreshHistory();
//     refreshAlerts();
//   }, [checkEngine, refreshHistory, refreshAlerts]);

//   // Ask the backend to profile a newly selected CSV before the expensive model scan.
//   useEffect(() => {
//     if (!file) {
//       setProfile(null);
//       return undefined;
//     }
//     let cancelled = false;
//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('file', file);
//     setProfileLoading(true);
//     axios.post(`${API_URL}/inspect`, formData, { timeout: 90000 })
//       .then((response) => {
//         if (!cancelled) setProfile(response.data);
//       })
//       .catch((err) => {
//         if (!cancelled) setProfile({ error: errorMessage(err) });
//       })
//       .finally(() => {
//         if (!cancelled) setProfileLoading(false);
//       });
//     return () => { cancelled = true; };
//   }, [file, dataset]);

//   // Escape closes the inspector and the column menu
//   useEffect(() => {
//     if (!selectedThreat && !showColMenu) return undefined;
//     const onKey = (e) => {
//       if (e.key === 'Escape') {
//         setSelectedThreat(null);
//         setShowColMenu(false);
//       }
//     };
//     window.addEventListener('keydown', onKey);
//     return () => window.removeEventListener('keydown', onKey);
//   }, [selectedThreat, showColMenu]);

//   // Compare the CSV header with the columns the chosen dataset's model needs
//   useEffect(() => {
//     if (!file) {
//       setSchemaCheck(null);
//       return undefined;
//     }
//     let cancelled = false;
//     (async () => {
//       try {
//         const [{ data }, header] = await Promise.all([
//           axios.get(`${API_URL}/schema/${dataset}`, { timeout: 90000 }),
//           readCsvHeader(file),
//         ]);
//         if (cancelled) return;
//         const have = new Set(header);
//         setSchemaCheck({
//           dataset,
//           required: data.required_columns.length,
//           missing: data.required_columns.filter((c) => !have.has(c)),
//         });
//       } catch {
//         if (!cancelled) setSchemaCheck(null); // older backend or unreadable file: skip the check
//       }
//     })();
//     return () => {
//       cancelled = true;
//     };
//   }, [file, dataset]);

//   const handleFile = (e) => {
//     const f = e.target.files[0];
//     if (!f) return;
//     if (!f.name.toLowerCase().endsWith('.csv')) {
//       setError('Only .csv files are supported. Export your security logs as CSV and try again.');
//       return;
//     }
//     if (f.size > MAX_UPLOAD_MB * 1024 * 1024) {
//       setError(`This file is ${formatBytes(f.size)}. The upload limit is ${MAX_UPLOAD_MB} MB.`);
//       return;
//     }
//     setError(null);
//     setFile(f);
//     setProfile(null);
//     setResult(null);
//     setCompareResult(null);
//     setCompareError(null);
//   };

//   const handleScan = async (e) => {
//     e.preventDefault();
//     if (!file) {
//       setError('Please upload a valid security log CSV file.');
//       return;
//     }

//     setLoading(true);
//     setError(null);
//     setResult(null);
//     setSelectedThreat(null);

//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('model_type', modelType);
//     formData.append('file', file);

//     try {
//       // Do not attach onUploadProgress here. Some browsers trigger a CORS
//       // preflight for upload progress listeners; diagnose/favor mobile compatibility.
//       const response = await axios.post(`${API_URL}/predict`, formData, {
//         timeout: 600000,
//       });
//       const data = response.data;
//       const hasScores = Array.isArray(data.threat_meta) && data.threat_meta.length > 0;

//       setResult(data);
//       setSearchTerm('');
//       setSevFilter('all');
//       setPage(1);
//       setVisibleCols(null);
//       setCatCol(null);
//       setSortKey(hasScores ? '@score' : '@row');
//       setSortDir(hasScores ? 'desc' : 'asc');
//       setLastRun({ dataset, model: modelType, fileName: file.name, scanId: data.scan_id });
//       setEngine('online');
//       await Promise.all([refreshHistory(), refreshAlerts()]);
//       notify(`Scan #${data.scan_id} completed and saved to scan history.`);
//     } catch (error) {
//       console.error("Prediction request failed:", error);
//       console.error("Request URL:", error.config?.url || `${API_URL}/predict`);
//       console.error("HTTP status:", error.response?.status);
//       console.error("Server response:", error.response?.data);
//       console.error("Error message:", error.message);

//       setError(
//         error.response
//           ? `Backend returned HTTP ${error.response.status}: ${typeof error.response.data?.detail === 'string' ? error.response.data.detail : JSON.stringify(error.response.data || {})}`
//           : `Connection failed: ${error.message}. Request URL: ${error.config?.url || `${API_URL}/predict`}`
//       );
//       if (!error.response) setEngine('offline');
//     } finally {
//       setLoading(false);
//     }
//   };

//   const handleCompare = async () => {
//     if (!file) {
//       setCompareError('Upload a CSV log first, then run the comparison.');
//       return;
//     }
//     setComparing(true);
//     setCompareError(null);

//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('file', file);

//     try {
//       const response = await axios.post(`${API_URL}/compare`, formData, {
//         timeout: 1200000,
//       });
//       setCompareResult({ ...response.data, file: file.name });
//       notify('Model comparison completed.');
//     } catch (error) {
//       console.error("Model comparison request failed:", error);
//       console.error("Request URL:", error.config?.url || `${API_URL}/compare`);
//       console.error("HTTP status:", error.response?.status);
//       console.error("Server response:", error.response?.data);
//       console.error("Error message:", error.message);
//       setCompareError(
//         error.response
//           ? `Backend returned HTTP ${error.response.status}: ${typeof error.response.data?.detail === 'string' ? error.response.data.detail : JSON.stringify(error.response.data || {})}`
//           : `Connection failed: ${error.message}. Request URL: ${error.config?.url || `${API_URL}/compare`}`
//       );
//     } finally {
//       setComparing(false);
//     }
//   };

//   /* ----- derived data ----- */
//   const threats = useMemo(() => {
//     if (!result || !result.threat_details) return [];
//     const meta = result.threat_meta || [];
//     return result.threat_details.map((data, id) => ({ id, data, meta: meta[id] || null }));
//   }, [result]);

//   const hasMeta = threats.length > 0 && threats[0].meta !== null;
//   const allCols = useMemo(() => (threats.length ? Object.keys(threats[0].data) : []), [threats]);
//   const defaultCols = useMemo(
//     () => allCols.filter((c) => c !== 'predicted_status').slice(0, 3),
//     [allCols]
//   );
//   const shownCols = visibleCols ? allCols.filter((c) => visibleCols.includes(c)) : defaultCols;

//   const filteredThreats = useMemo(() => {
//     const q = searchTerm.trim().toLowerCase();
//     return threats.filter((t) => {
//       if (sevFilter !== 'all' && t.meta?.severity !== sevFilter) return false;
//       if (!q) return true;
//       return (
//         Object.values(t.data).some((val) => String(val).toLowerCase().includes(q)) ||
//         Boolean(t.meta && t.meta.severity.includes(q))
//       );
//     });
//   }, [threats, searchTerm, sevFilter]);

//   const sortedThreats = useMemo(() => {
//     const dir = sortDir === 'asc' ? 1 : -1;
//     return [...filteredThreats].sort((a, b) => {
//       let r;
//       if (sortKey === '@row') r = a.id - b.id;
//       else if (sortKey === '@score') r = compareValues(a.meta?.score, b.meta?.score);
//       else if (sortKey === '@severity') {
//         r = (SEV_RANK[a.meta?.severity] || 0) - (SEV_RANK[b.meta?.severity] || 0)
//           || compareValues(a.meta?.score, b.meta?.score);
//       } else r = compareValues(a.data[sortKey], b.data[sortKey]);
//       return r * dir;
//     });
//   }, [filteredThreats, sortKey, sortDir]);

//   const pageCount = Math.max(1, Math.ceil(sortedThreats.length / pageSize));
//   const safePage = Math.min(page, pageCount);
//   const pageRows = sortedThreats.slice((safePage - 1) * pageSize, safePage * pageSize);
//   const rangeStart = sortedThreats.length ? (safePage - 1) * pageSize + 1 : 0;
//   const rangeEnd = Math.min(safePage * pageSize, sortedThreats.length);

//   const threatRate = useMemo(() => {
//     if (!result || !result.summary) return 0;
//     const total = Number(result.summary.total_records);
//     const flagged = Number(result.summary.detected_threats);
//     return total > 0 ? Math.min(100, (flagged / total) * 100) : 0;
//   }, [result]);

//   const analytics = useMemo(() => {
//     if (!threats.length) return null;
//     const sev = { high: 0, medium: 0, low: 0 };
//     threats.forEach((t) => {
//       if (t.meta && t.meta.severity in sev) sev[t.meta.severity] += 1;
//     });
//     return {
//       sev,
//       hasSev: sev.high + sev.medium + sev.low > 0,
//       catCols: findCategoricalCols(threats, allCols),
//       timeline: buildTimeline(threats, allCols),
//     };
//   }, [threats, allCols]);

//   const truncated = Boolean(result?.summary?.threats_truncated);
//   const sevTotals = result?.summary?.severity_counts || (analytics ? analytics.sev : null);
//   const catCols = analytics ? analytics.catCols : [];
//   const activeCat =
//     catCol && catCols.includes(catCol)
//       ? catCol
//       : catCols.find((c) => /attack|cat|proto|service|label|port|\bip\b|addr/i.test(c)) || catCols[0] || null;
//   const topList = useMemo(() => (activeCat ? topCounts(threats, activeCat) : []), [threats, activeCat]);

//   /* ----- handlers ----- */
//   const onSort = (key) => {
//     setPage(1);
//     if (key === sortKey) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
//     else {
//       setSortKey(key);
//       setSortDir(key === '@score' || key === '@severity' ? 'desc' : 'asc');
//     }
//   };

//   const toggleCol = (c) =>
//     setVisibleCols((cur) => {
//       const base = cur || defaultCols;
//       return base.includes(c) ? base.filter((x) => x !== c) : [...base, c];
//     });

//   const exportRows = () =>
//     sortedThreats.map(({ id, data, meta }) => ({
//       row: meta?.row || id + 1,
//       ...(meta ? { severity: meta.severity, model_score: meta.score, alert_id: meta.alert_id } : {}),
//       ...data,
//     }));

//   const exportName = () => {
//     const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, '');
//     const run = lastRun || { dataset, model: modelType };
//     return `ai-siem-threats-${run.dataset}-${run.model}-${stamp}`;
//   };

//   const exportCsv = () => {
//     const rows = exportRows();
//     if (!rows.length) return;
//     const cols = Object.keys(rows[0]);
//     const text = [cols.map(csvCell).join(','), ...rows.map((r) => cols.map((c) => csvCell(r[c])).join(','))].join('\n');
//     downloadText(`${exportName()}.csv`, text, 'text/csv;charset=utf-8');
//     notify(`Exported ${num(rows.length)} threats as CSV.`);
//   };

//   const exportJson = () => {
//     const rows = exportRows();
//     if (!rows.length) return;
//     downloadText(`${exportName()}.json`, JSON.stringify(rows, null, 2), 'application/json');
//     notify(`Exported ${num(rows.length)} threats as JSON.`);
//   };

//   // Rebuild the uploaded CSV in the browser and append every row's model output.
//   // The API returns prediction arrays so the backend does not need to echo all benign rows.
//   const exportFullScanCsv = async () => {
//     if (!file || !Array.isArray(result?.all_predictions)) {
//       notify('Run a scan with the selected CSV before exporting the complete result.');
//       return;
//     }
//     try {
//       const parsed = parseCsvDocument(await file.text());
//       if (parsed.length < 2) throw new Error('The selected CSV has no data rows.');
//       const headers = parsed[0];
//       const rows = parsed.slice(1);
//       if (rows.length !== result.all_predictions.length) {
//         throw new Error(`CSV rows (${rows.length}) do not match predictions (${result.all_predictions.length}).`);
//       }
//       const outputHeaders = [...headers, 'predicted_status', 'model_score'];
//       const outputRows = rows.map((row, index) => {
//         const padded = headers.map((_, col) => row[col] ?? '');
//         return [...padded, result.all_predictions[index], result.all_scores?.[index] ?? ''];
//       });
//       const csv = [outputHeaders, ...outputRows].map((row) => row.map(csvCell).join(',')).join('\r\n');
//       downloadText(`${exportName()}-complete.csv`, csv, 'text/csv;charset=utf-8');
//       notify(`Exported all ${num(rows.length)} records with predictions.`);
//     } catch (err) {
//       setError(`Complete export failed: ${err.message}`);
//     }
//   };

//   const handleAlertStatus = async (alertId, status) => {
//     setStatusBusyId(alertId);
//     try {
//       await axios.patch(`${API_URL}/alerts/${alertId}`, { status }, { timeout: 30000 });
//       await refreshAlerts();
//       setSelectedThreat((current) => current && current.meta?.alert_id === alertId
//         ? { ...current, meta: { ...current.meta, status } }
//         : current);
//       notify(`Alert #${alertId} marked ${status}.`);
//     } catch (err) {
//       setError(`Could not update alert status: ${errorMessage(err)}`);
//     } finally {
//       setStatusBusyId(null);
//     }
//   };

//   const handleClearHistory = async () => {
//     try {
//       await axios.delete(`${API_URL}/history`, { timeout: 30000 });
//       await refreshHistory();
//       notify('Persistent scan history cleared.');
//     } catch (err) {
//       setError(`Could not clear history: ${errorMessage(err)}`);
//     }
//   };

//   const handleRowKey = (e, threat) => {
//     if (e.key === 'Enter' || e.key === ' ') {
//       e.preventDefault();
//       setSelectedThreat(threat);
//     }
//   };

//   const busy = loading || comparing;
//   const engineText = {
//     checking: 'Waking up engine...',
//     online: 'API online · models load on demand',
//     offline: 'Backend offline',
//   }[engine];
//   const sortProps = { sortKey, sortDir, onSort };

//   return (
//     <div className="siem">
//       {/* TOAST */}
//       {toast && (
//         <div className="toast" role="status" aria-live="polite">
//           <span className="toast-dot" />
//           <span>
//             <strong>AI-SIEM:</strong> {toast}
//           </span>
//         </div>
//       )}

//       {/* HEADER */}
//       <header className="siem-header">
//         <div className="brand">
//           <svg className="brand-logo" viewBox="0 0 32 32" aria-hidden="true">
//             <path d="M16 3l11 4v8c0 7-4.6 12.3-11 14C9.6 27.3 5 22 5 15V7z" />
//             <path d="M11 16l3.5 3.5L21 12.5" />
//           </svg>
//           <div>
//             <h1 className="brand-title">AI-SIEM</h1>
//             <p className="brand-tagline">
//               AI-driven Security Information and Event Management for intrusion detection
//             </p>
//           </div>
//         </div>
//         <div className={`engine-status ${busy ? 'is-busy' : `is-${engine}`}`}>
//           <span className="engine-dot" />
//           <span>{busy ? 'Analyzing logs' : engineText}</span>
//           {!busy && engine === 'offline' && (
//             <button type="button" className="link-btn" onClick={checkEngine}>Retry</button>
//           )}
//         </div>
//       </header>

//       {API_URL_MISSING && (
//         <div className="alert-warn" role="alert" style={{ margin: '12px 24px' }}>
//           <strong>API URL not set.</strong> This build was made without VITE_API_URL, so it is calling{' '}
//           {API_HOST}. Set VITE_API_URL on the static site and redeploy with a cleared build cache.
//         </div>
//       )}
//       {engine === 'online' && backendOutdated && (
//         <div className="alert-warn" role="alert" style={{ margin: '12px 24px' }}>
//           <strong>Outdated backend.</strong> The server at {API_HOST} is not running the latest code, so scans
//           may fail with errors such as a missing saved_models file. Redeploy the backend service from the
//           latest commit, then reload this page.
//         </div>
//       )}

//       <main className="layout">
//         {/* LEFT: SCAN CONTROLS */}
//         <section className="panel controls" aria-labelledby="controls-title">
//           <div className="panel-head">
//             <h2 className="panel-title" id="controls-title">Scan setup</h2>
//             <span className="tag">v4.0 · M2</span>
//           </div>

//           <form onSubmit={handleScan} className="scan-form">
//             <div>
//               <label className="field-label" htmlFor="dataset">Target dataset</label>
//               <select id="dataset" className="field-input" value={dataset} onChange={(e) => setDataset(e.target.value)}>
//                 {DATASETS.map((d) => (
//                   <option key={d.value} value={d.value}>{d.label}</option>
//                 ))}
//               </select>
//             </div>

//             <div>
//               <label className="field-label" htmlFor="model">Detection model</label>
//               <select id="model" className="field-input" value={modelType} onChange={(e) => setModelType(e.target.value)}>
//                 {MODELS.map((m) => (
//                   <option key={m.value} value={m.value}>{m.label}</option>
//                 ))}
//               </select>
//             </div>

//             <div>
//               <label className="field-label" htmlFor="logs">Security logs (CSV)</label>
//               <div className={`dropzone ${file ? 'has-file' : ''}`}>
//                 <input id="logs" type="file" accept=".csv,text/csv,application/vnd.ms-excel" className="dropzone-input" onChange={handleFile} />
//                 <svg className="dropzone-icon" viewBox="0 0 24 24" aria-hidden="true">
//                   <path d="M12 16V4M7 9l5-5 5 5M4 16v3a1 1 0 001 1h14a1 1 0 001-1v-3" />
//                 </svg>
//                 {file ? (
//                   <>
//                     <span className="dropzone-file">{file.name}</span>
//                     <span className="dropzone-meta">{formatBytes(file.size)}</span>
//                   </>
//                 ) : (
//                   <span>
//                     Drag a CSV log here or <span className="dropzone-link">browse</span>
//                     <span className="dropzone-meta">CSV only, up to {MAX_UPLOAD_MB} MB</span>
//                   </span>
//                 )}
//               </div>
//               {schemaCheck && schemaCheck.dataset === dataset && schemaCheck.missing.length > 0 && (
//                 <div className="alert-warn" role="alert">
//                   <strong>Columns missing.</strong> This file lacks {schemaCheck.missing.length} of the{' '}
//                   {schemaCheck.required} columns the {DATASET_SHORT[dataset]} model needs, such as{' '}
//                   {schemaCheck.missing.slice(0, 3).map((c) => `"${c}"`).join(', ')}. Check the dataset
//                   selection or the file before scanning.
//                 </div>
//               )}
//               {schemaCheck && schemaCheck.dataset === dataset && schemaCheck.missing.length === 0 && (
//                 <p className="field-ok">All {schemaCheck.required} required columns found.</p>
//               )}
//               {(profileLoading || profile) && (
//                 <div className="profile-card">
//                   <div className="card-head">
//                     <h3 className="card-title">Dataset profile</h3>
//                     <span className="tag">Pre-scan check</span>
//                   </div>
//                   {profileLoading && <p className="note">Inspecting CSV structure and feature quality…</p>}
//                   {profile?.error && <p className="profile-error">{profile.error}</p>}
//                   {profile && !profile.error && (
//                     <>
//                       <div className="profile-grid">
//                         <div><span>Records</span><strong>{num(profile.total_records)}</strong></div>
//                         <div><span>Columns</span><strong>{num(profile.total_columns)}</strong></div>
//                         <div><span>Missing cells</span><strong>{num(profile.missing_cells)}</strong></div>
//                         <div><span>Duplicates</span><strong>{num(profile.duplicate_rows)}</strong></div>
//                         <div><span>Numeric</span><strong>{num(profile.numeric_features)}</strong></div>
//                         <div><span>Categorical</span><strong>{num(profile.categorical_features)}</strong></div>
//                       </div>
//                       <p className={profile.schema_valid ? 'field-ok' : 'profile-error'}>
//                         {profile.schema_valid ? 'Dataset schema matches the selected model.' : `Schema mismatch: ${profile.missing_required_columns.length} required columns are missing.`}
//                       </p>
//                       {profile.drift && (
//                         <div className={`drift-card ${profile.drift.changed_feature_count > 0 ? 'drift-card--warning' : ''}`}>
//                           <strong>Batch drift screening</strong>
//                           {!profile.drift.has_baseline ? (
//                             <p>No previous successful scan exists for this dataset yet. The first scan creates the baseline.</p>
//                           ) : (
//                             <>
//                               <p>{profile.drift.message} {num(profile.drift.changed_feature_count)} of {num(profile.drift.features_checked)} numeric features crossed the screening threshold.</p>
//                               {profile.drift.changed_features?.length > 0 && (
//                                 <div className="chips">{profile.drift.changed_features.slice(0, 5).map((item) => <span className="chip" key={item.feature}>{item.feature}: {item.mean_shift_in_baseline_std}σ</span>)}</div>
//                               )}
//                               <small>Heuristic comparison with the last successful scan; not proof of an attack or model degradation.</small>
//                             </>
//                           )}
//                         </div>
//                       )}
//                       {profile.preview_rows?.length > 0 && (
//                         <details className="preview-details">
//                           <summary>Preview first {profile.preview_rows.length} rows</summary>
//                           <div className="table-wrap preview-wrap">
//                             <table className="data-table">
//                               <thead><tr>{profile.preview_columns.map((col) => <th key={col}>{col}</th>)}</tr></thead>
//                               <tbody>{profile.preview_rows.map((row, index) => (
//                                 <tr key={index}>{profile.preview_columns.map((col) => <td key={col}>{row[col] == null ? '—' : String(row[col])}</td>)}</tr>
//                               ))}</tbody>
//                             </table>
//                           </div>
//                         </details>
//                       )}
//                     </>
//                   )}
//                 </div>
//               )}
//             </div>

//             <button type="submit" disabled={loading || (schemaCheck?.dataset === dataset && schemaCheck.missing.length > 0)} className="scan-btn">
//               {loading && <span className="spinner" aria-hidden="true" />}
//               {loading ? 'Analyzing logs...' : 'Run threat scan'}
//             </button>
//           </form>

//           {loading && (
//             <div className="progress" aria-live="polite">
//               <div className="progress-track">
//                 <span className="progress-fill is-indeterminate" />
//               </div>
//               <div className="progress-label">
//                 <span>Uploading CSV and analyzing logs…</span>
//               </div>
//             </div>
//           )}

//           {error && (
//             <div className="alert-error" role="alert">
//               <strong>Error:</strong> {error}
//             </div>
//           )}

//           <div className="panel-foot">
//             <span>Endpoint</span>
//             <span>{API_HOST}</span>
//           </div>
//         </section>

//         {/* RIGHT: SUMMARY + TABS */}
//         <div className="results">
//           {result && (
//             <>
//               <div className="stats">
//                 <div className="stat">
//                   <div>
//                     <p className="stat-label">Total flow records</p>
//                     <p className="stat-value">{num(result.summary.total_records)}</p>
//                   </div>
//                 </div>
//                 <div className="stat stat--green">
//                   <div>
//                     <p className="stat-label">Normal traffic</p>
//                     <p className="stat-value">{num(result.summary.normal_traffic)}</p>
//                   </div>
//                 </div>
//                 <div className="stat stat--magenta">
//                   <div>
//                     <p className="stat-label">Threats flagged</p>
//                     <p className="stat-value">{num(result.summary.detected_threats)}</p>
//                   </div>
//                   <div
//                     className="ring"
//                     style={{ '--pct': threatRate }}
//                     role="img"
//                     aria-label={`${threatRate.toFixed(1)} percent of records flagged`}
//                   >
//                     <span className="ring-text">{threatRate.toFixed(1)}%</span>
//                   </div>
//                 </div>
//                 {result.summary.elapsed_seconds != null && (
//                   <div className="stat stat--amber">
//                     <div>
//                       <p className="stat-label">Scan time</p>
//                       <p className="stat-value">{result.summary.elapsed_seconds}s</p>
//                     </div>
//                   </div>
//                 )}
//               </div>
//               {lastRun && (
//                 <div className="run-info">
//                   <span className="tag">{DATASET_SHORT[lastRun.dataset]}</span>
//                   <span className="tag">{MODEL_SHORT[lastRun.model]}</span>
//                   <span className="tag">{lastRun.fileName}</span>
//                   {lastRun.scanId && <span className="tag">Scan #{lastRun.scanId}</span>}
//                   <button type="button" className="btn-ghost btn-ghost--accent" onClick={exportFullScanCsv}>Export full scan CSV</button>
//                 </div>
//               )}
//             </>
//           )}

//           <div className="pipeline-strip" aria-label="Detection workflow">
//             <span>CSV ingestion</span><i>›</i><span>Validation &amp; cleaning</span><i>›</i>
//             <span>Event encoding / TF-IDF</span><i>›</i><span>Basepoint similarity</span><i>›</i>
//             <span>ANN + ML</span><i>›</i><span>SIEM alerts</span>
//           </div>
//           <section className={`panel feed ${loading ? 'is-scanning' : ''}`}>
//             <div className="tabs" role="tablist" aria-label="Dashboard views">
//               {TABS.map(([key, label]) => (
//                 <button
//                   key={key}
//                   type="button"
//                   role="tab"
//                   id={`tab-${key}`}
//                   aria-selected={tab === key}
//                   aria-controls={`panel-${key}`}
//                   className="tab"
//                   onClick={() => setTab(key)}
//                 >
//                   {label}
//                 </button>
//               ))}
//             </div>

//             {/* ---------- THREAT FEED ---------- */}
//             {tab === 'feed' && (
//               <div role="tabpanel" id="panel-feed" aria-labelledby="tab-feed">
//                 {!result ? (
//                   <div className="empty">
//                     <strong>{loading ? 'Analyzing your logs...' : 'No scan yet'}</strong>
//                     <span>
//                       {loading
//                         ? 'Detected threats will appear here as soon as the scan finishes.'
//                         : 'Choose a dataset and model, upload a CSV log, then run the threat scan.'}
//                     </span>
//                   </div>
//                 ) : threats.length === 0 ? (
//                   <div className="empty empty--safe">
//                     <strong>No threats detected</strong>
//                     <span>Zero malicious anomalies were found in this batch.</span>
//                   </div>
//                 ) : (
//                   <>
//                     {truncated && (
//                       <div className="banner" role="note">
//                         Showing the {num(result.summary.threats_returned)} highest-scoring threats out of{' '}
//                         {num(result.summary.detected_threats)}. Threat-only exports use the returned rows;
//                         the full scan export includes every row with its prediction.
//                       </div>
//                     )}
//                     <div className="toolbar">
//                       <div className="toolbar-actions">
//                         <span className="tag tag-hot">{num(sortedThreats.length)} flagged</span>
//                         <input
//                           type="text"
//                           className="search-input"
//                           placeholder="Filter threats..."
//                           aria-label="Filter threats"
//                           value={searchTerm}
//                           onChange={(e) => {
//                             setSearchTerm(e.target.value);
//                             setPage(1);
//                           }}
//                         />
//                         {hasMeta && analytics && (
//                           <div className="seg-group" role="group" aria-label="Filter by severity">
//                             {['all', 'high', 'medium', 'low'].map((level) => (
//                               <button
//                                 key={level}
//                                 type="button"
//                                 className={`seg seg--${level} ${sevFilter === level ? 'is-active' : ''}`}
//                                 aria-pressed={sevFilter === level}
//                                 onClick={() => {
//                                   setSevFilter(level);
//                                   setPage(1);
//                                 }}
//                               >
//                                 {level === 'all' ? 'All' : level}
//                                 <span className="seg-count">
//                                   {level === 'all' ? num(threats.length) : num(analytics.sev[level])}
//                                 </span>
//                               </button>
//                             ))}
//                           </div>
//                         )}
//                       </div>
//                       <div className="toolbar-actions">
//                         <div className="menu-wrap">
//                           <button
//                             type="button"
//                             className="btn-ghost"
//                             aria-expanded={showColMenu}
//                             onClick={() => setShowColMenu((s) => !s)}
//                           >
//                             Columns ({shownCols.length})
//                           </button>
//                           {showColMenu && (
//                             <>
//                               <div className="menu-scrim" onClick={() => setShowColMenu(false)} />
//                               <div className="menu" role="group" aria-label="Choose columns">
//                                 {allCols.map((c) => (
//                                   <label key={c} className="menu-item">
//                                     <input type="checkbox" checked={shownCols.includes(c)} onChange={() => toggleCol(c)} />
//                                     <span>{c}</span>
//                                   </label>
//                                 ))}
//                               </div>
//                             </>
//                           )}
//                         </div>
//                         <button type="button" className="btn-ghost" onClick={exportCsv}>Export CSV</button>
//                         <button type="button" className="btn-ghost" onClick={exportJson}>Export threats JSON</button>
//                       </div>
//                     </div>

//                     {sortedThreats.length === 0 ? (
//                       <div className="empty">
//                         <strong>No matches</strong>
//                         <span>No threats match your filter. Try a different keyword.</span>
//                       </div>
//                     ) : (
//                       <>
//                         <div className="feed-scroll">
//                           <table className="threat-table">
//                             <thead>
//                               <tr>
//                                 <SortHeader k="@row" label="Row" {...sortProps} />
//                                 {hasMeta ? <SortHeader k="@severity" label="Severity" {...sortProps} /> : <th>Status</th>}
//                                 {hasMeta && <SortHeader k="@score" label="Score" {...sortProps} />}
//                                 {shownCols.map((c) => (
//                                   <SortHeader key={c} k={c} label={c} {...sortProps} />
//                                 ))}
//                                 <th className="col-action">Action</th>
//                               </tr>
//                             </thead>
//                             <tbody>
//                               {pageRows.map((t) => (
//                                 <tr
//                                   key={t.id}
//                                   className="threat-row"
//                                   tabIndex={0}
//                                   onClick={() => setSelectedThreat(t)}
//                                   onKeyDown={(e) => handleRowKey(e, t)}
//                                 >
//                                   <td className="col-index">#{t.meta?.row ?? (t.id + 1)}</td>
//                                   <td><SeverityBadge severity={t.meta?.severity} /></td>
//                                   {hasMeta && (
//                                     <td className="col-score">
//                                       <span className="score">
//                                         <span className="score-bar"><i style={{ width: `${Math.round(t.meta.score * 100)}%` }} /></span>
//                                         {t.meta.score.toFixed(3)}
//                                       </span>
//                                     </td>
//                                   )}
//                                   {shownCols.map((c) => (
//                                     <td key={c} className="col-attr" data-label={c} title={`${c}: ${t.data[c]}`}>
//                                       {t.data[c] === null ? 'null' : String(t.data[c])}
//                                     </td>
//                                   ))}
//                                   <td className="col-action">
//                                     <button
//                                       type="button"
//                                       className="btn-ghost"
//                                       onClick={(e) => {
//                                         e.stopPropagation();
//                                         setSelectedThreat(t);
//                                       }}
//                                     >
//                                       Inspect
//                                     </button>
//                                   </td>
//                                 </tr>
//                               ))}
//                             </tbody>
//                           </table>
//                         </div>

//                         <div className="pager">
//                           <span>
//                             {num(rangeStart)}-{num(rangeEnd)} of {num(sortedThreats.length)}
//                           </span>
//                           <div className="pager-controls">
//                             <label htmlFor="page-size">Rows per page</label>
//                             <select
//                               id="page-size"
//                               className="field-input select-sm"
//                               value={pageSize}
//                               onChange={(e) => {
//                                 setPageSize(Number(e.target.value));
//                                 setPage(1);
//                               }}
//                             >
//                               {PAGE_SIZES.map((s) => (
//                                 <option key={s} value={s}>{s}</option>
//                               ))}
//                             </select>
//                             <button type="button" className="btn-ghost" disabled={safePage <= 1} onClick={() => setPage(safePage - 1)}>
//                               Previous
//                             </button>
//                             <span>Page {safePage} of {pageCount}</span>
//                             <button type="button" className="btn-ghost" disabled={safePage >= pageCount} onClick={() => setPage(safePage + 1)}>
//                               Next
//                             </button>
//                           </div>
//                         </div>
//                       </>
//                     )}
//                   </>
//                 )}
//               </div>
//             )}

//             {/* ---------- ANALYTICS ---------- */}
//             {tab === 'analytics' && (
//               <div role="tabpanel" id="panel-analytics" aria-labelledby="tab-analytics">
//                 {!result ? (
//                   <div className="empty">
//                     <strong>No data to chart</strong>
//                     <span>Run a threat scan to see charts and evaluation metrics.</span>
//                   </div>
//                 ) : (
//                   <div className="analytics">
//                     {truncated && (
//                       <div className="banner card--wide" role="note">
//                         Severity totals and the donut cover all {num(result.summary.detected_threats)} threats.
//                         The value and time charts use the {num(result.summary.threats_returned)} highest-scoring ones.
//                       </div>
//                     )}
//                     <div className="card">
//                       <h3 className="card-title">Normal vs threat traffic</h3>
//                       <div className="donut-wrap">
//                         <div className="donut" style={{ '--p': threatRate }} role="img" aria-label={`${threatRate.toFixed(1)} percent flagged`}>
//                           <div className="donut-center">
//                             <strong>{threatRate.toFixed(1)}%</strong>
//                             <span>flagged</span>
//                           </div>
//                         </div>
//                         <ul className="legend">
//                           <li><i className="dot dot--threat" />Threats: {num(result.summary.detected_threats)}</li>
//                           <li><i className="dot dot--normal" />Normal: {num(result.summary.normal_traffic)}</li>
//                         </ul>
//                       </div>
//                     </div>

//                     {analytics && analytics.hasSev && sevTotals && (
//                       <div className="card">
//                         <h3 className="card-title">Threats by severity</h3>
//                         <BarList
//                           items={[
//                             { label: 'High', value: sevTotals.high, color: 'var(--red)' },
//                             { label: 'Medium', value: sevTotals.medium, color: 'var(--amber)' },
//                             { label: 'Low', value: sevTotals.low, color: 'var(--cyan)' },
//                           ]}
//                         />
//                       </div>
//                     )}

//                     {catCols.length > 0 && (
//                       <div className="card">
//                         <div className="card-head">
//                           <h3 className="card-title">Most common values</h3>
//                           <select
//                             className="field-input select-sm"
//                             aria-label="Column to summarize"
//                             value={activeCat || ''}
//                             onChange={(e) => setCatCol(e.target.value)}
//                           >
//                             {catCols.map((c) => (
//                               <option key={c} value={c}>{c}</option>
//                             ))}
//                           </select>
//                         </div>
//                         <BarList items={topList} />
//                       </div>
//                     )}

//                     {analytics && analytics.timeline && (
//                       <div className="card card--wide">
//                         <h3 className="card-title">Threats over time ({analytics.timeline.col})</h3>
//                         <div className="timeline" role="img" aria-label="Threat count over time">
//                           {analytics.timeline.counts.map((c, i) => (
//                             <span
//                               key={i}
//                               title={`${c} threats`}
//                               style={{ height: `${(c / Math.max(1, ...analytics.timeline.counts)) * 100}%` }}
//                             />
//                           ))}
//                         </div>
//                         <div className="timeline-axis">
//                           <span>{new Date(analytics.timeline.min).toLocaleString()}</span>
//                           <span>{new Date(analytics.timeline.max).toLocaleString()}</span>
//                         </div>
//                       </div>
//                     )}

//                     <div className="card card--wide">
//                       <h3 className="card-title">Evaluation metrics (labelled CSV only)</h3>
//                       {result.metrics ? (
//                         <MetricsPanel metrics={result.metrics} />
//                       ) : (
//                         <p className="note">
//                           Include a ground-truth label/class column in the test CSV to calculate accuracy, precision, recall, F1, FPR and the confusion matrix.
//                         </p>
//                       )}
//                     </div>
//                   </div>
//                 )}
//               </div>
//             )}

//             {/* ---------- MODEL COMPARISON ---------- */}
//             {tab === 'compare' && (
//               <div role="tabpanel" id="panel-compare" aria-labelledby="tab-compare">
//                 <div className="toolbar">
//                   <p className="note note--flush">
//                     Runs your uploaded CSV through all eight models on {DATASET_SHORT[dataset]}.
//                     Large files can take a few minutes.
//                   </p>
//                   <button type="button" className="scan-btn scan-btn--inline" disabled={comparing || loading} onClick={handleCompare}>
//                     {comparing && <span className="spinner" aria-hidden="true" />}
//                     {comparing ? 'Comparing models...' : 'Compare all models'}
//                   </button>
//                 </div>
//                 {compareError && (
//                   <div className="alert-error" role="alert">
//                     <strong>Error:</strong> {compareError}
//                   </div>
//                 )}
//                 {compareResult ? (
//                   <CompareTable data={compareResult} />
//                 ) : (
//                   !compareError && (
//                     <div className="empty">
//                       <strong>{comparing ? 'Running every model...' : 'No comparison yet'}</strong>
//                       <span>
//                         {comparing
//                           ? 'Results appear here when all models have finished.'
//                           : 'Upload a CSV, choose a dataset, then compare all models to see where they agree.'}
//                       </span>
//                     </div>
//                   )
//                 )}
//               </div>
//             )}

//             {/* ---------- ARCHITECTURE MAPPING AND PROJECT CONTRIBUTIONS ---------- */}
//             {tab === 'architecture' && (
//               <div role="tabpanel" id="panel-architecture" aria-labelledby="tab-architecture" className="architecture-view">
//                 <div className="architecture-heading">
//                   <span className="tag">FINAL IMPLEMENTED ARCHITECTURE</span>
//                   <h2>AI-SIEM processing pipeline</h2>
//                   <p className="note">This view maps the running application to the base research workflow and separates the new implementation contributions.</p>
//                 </div>
//                 <div className="architecture-flow">
//                   <article className="architecture-stage">
//                     <span className="stage-number">01</span><h3>Data ingestion</h3>
//                     <p>CSV upload · dataset selection · header/schema validation · dataset preview</p>
//                     <span className="stage-output">Output: validated flow records</span>
//                   </article>
//                   <div className="architecture-arrow">↓</div>
//                   <article className="architecture-stage">
//                     <span className="stage-number">02</span><h3>Event preprocessing &amp; profiling</h3>
//                     <p>Missing/infinite value cleaning → fitted EventEncoder → stored TF-IDF vectorizer → cosine similarity with stored basepoint → scaler and clipping</p>
//                     <span className="stage-output">Output: model-compatible event-profile feature vector</span>
//                   </article>
//                   <div className="architecture-arrow">↓</div>
//                   <article className="architecture-stage architecture-stage--models">
//                     <span className="stage-number">03</span><h3>AI learning / inference engine</h3>
//                     <div className="architecture-models">
//                       <span>FCNN</span><span>1D-CNN</span><span>LSTM</span><span>Random Forest</span><span>Decision Tree</span><span>SVM</span><span>KNN</span><span>Naive Bayes</span>
//                     </div>
//                     <span className="stage-output">Output: class prediction + model score</span>
//                   </article>
//                   <div className="architecture-arrow">↓</div>
//                   <article className="architecture-stage">
//                     <span className="stage-number">04</span><h3>Detection &amp; evaluation</h3>
//                     <p>Normal/Attack result · severity band · confusion matrix · Accuracy · Precision · Recall/TPR · FPR · Specificity · F1 · MCC · ROC-AUC / PR-AUC (when valid)</p>
//                     <span className="stage-output">Output: detection result and measurable evaluation</span>
//                   </article>
//                   <div className="architecture-arrow">↓</div>
//                   <article className="architecture-stage architecture-stage--enhanced">
//                     <span className="stage-number">05</span><h3>Enhanced SIEM operations</h3>
//                     <p>Multi-model consensus · disagreement review · source/destination alert correlation · batch drift screening · persistent SQLite alert queue · status updates · scan history · complete CSV export</p>
//                     <span className="stage-output">Output: analyst-ready threat monitoring</span>
//                   </article>
//                 </div>

//                 <div className="architecture-section">
//                   <h3 className="card-title">Mapping to the base research paper</h3>
//                   <div className="table-wrap">
//                     <table className="data-table">
//                       <thead><tr><th>Research paper phase</th><th>Corresponding project module</th><th>Implementation detail</th></tr></thead>
//                       <tbody>
//                         <tr><td>Collected security events</td><td>CSV ingestion</td><td>Dataset selection, upload, inspection and schema validation</td></tr>
//                         <tr><td>Data parsing / preprocessing</td><td>EventEncoder + cleaning</td><td>Fitted numerical bins, categorical tokens and missing-value handling</td></tr>
//                         <tr><td>TF-IDF normalization</td><td>Stored vectorizer</td><td>Transforms event-token documents using the fitted vectorizer</td></tr>
//                         <tr><td>Event profile / basepoints</td><td>Cosine similarity + scaler</td><td>Compares each vector to stored reference basepoints and prepares model features</td></tr>
//                         <tr><td>ANN learning engine</td><td>FCNN / CNN / LSTM</td><td>Loads saved Keras models for inference</td></tr>
//                         <tr><td>Conventional ML evaluation</td><td>RF / DT / SVM / KNN / NB</td><td>Runs the stored classifiers on the same prepared feature matrix</td></tr>
//                         <tr><td>Real-time threat detection / dashboard</td><td>CSV scan + React SIEM</td><td>Batch-based CSV inference, alerts, analytics and investigation</td></tr>
//                       </tbody>
//                     </table>
//                   </div>
//                   <div className="architecture-caveat">
//                     <strong>Research fidelity note:</strong> The supplied model artifacts use a fitted row-wise event encoder, TF-IDF vectorizer, basepoint similarity and scaler. The paper also describes grouping concurrent events by source/destination using sliding time windows before TF-IDF. That sliding-window aggregation is not inserted into this inference path because it would change the saved models' input distribution and shape. A strict reproduction would require rebuilding the training data and retraining all affected models with the windowed profiles.
//                   </div>
//                 </div>

//                 <div className="architecture-section">
//                   <h3 className="card-title">Our contribution / improvement over the base paper</h3>
//                   <p className="note">The base paper already proposes FCNN, CNN, LSTM and compares conventional ML classifiers. We therefore present the following system-level extensions as our contributions, not the existence of multiple models itself.</p>
//                   <div className="contribution-grid">
//                     <article className="contribution-card"><span>CONTRIBUTION 01</span><h4>Consensus &amp; disagreement analysis</h4><p>Combines predictions from all models that ran successfully, reports majority decisions, identifies tied votes and exposes non-unanimous records for analyst review.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 02</span><h4>False-alarm-aware evaluation</h4><p>Extends evaluation with FPR, TPR, specificity, balanced accuracy, MCC, ROC-AUC and PR-AUC when ground-truth labels and usable scores are present.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 03</span><h4>Persistent alert investigation</h4><p>Stores scan summaries and threat alerts in SQLite and supports New, Reviewed and Resolved workflows across page refreshes.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 04</span><h4>Dataset transparency &amp; export</h4><p>Profiles incoming CSV files before scanning, previews records and exports the complete input dataset with each row's prediction and model score.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 05</span><h4>Cross-record alert correlation</h4><p>Enriches suspicious rows with counts of other alerts sharing source or destination addresses when those columns exist.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 06</span><h4>Batch feature-drift screening</h4><p>Compares numeric feature means with the last successful scan for the same dataset and flags potential distribution shifts for review.</p></article>
//                   </div>
//                 </div>
//               </div>
//             )}

//             {/* ---------- PERSISTENT ALERT QUEUE ---------- */}
//             {tab === 'alerts' && (
//               <div role="tabpanel" id="panel-alerts" aria-labelledby="tab-alerts">
//                 <div className="toolbar alert-toolbar">
//                   <div>
//                     <h3 className="card-title">Persistent alert queue</h3>
//                     <p className="note note--flush">Alerts are stored by the backend in SQLite and remain after a browser refresh.</p>
//                   </div>
//                   <div className="toolbar-actions">
//                     <select className="field-input select-sm" value={alertStatusFilter} onChange={(event) => setAlertStatusFilter(event.target.value)} aria-label="Filter alert status">
//                       <option value="all">All statuses</option><option value="new">New</option><option value="reviewed">Reviewed</option><option value="resolved">Resolved</option>
//                     </select>
//                     <button type="button" className="btn-ghost" onClick={refreshAlerts} disabled={alertsLoading}>{alertsLoading ? 'Refreshing…' : 'Refresh alerts'}</button>
//                   </div>
//                 </div>
//                 <AlertsTable
//                   alerts={alerts.filter((alert) => alertStatusFilter === 'all' || alert.status === alertStatusFilter)}
//                   onStatusChange={handleAlertStatus}
//                   statusBusyId={statusBusyId}
//                   onInspect={(alert) => setSelectedThreat({
//                     id: alert.row_number - 1,
//                     data: alert.record,
//                     meta: {
//                       ...alert.meta,
//                       alert_id: alert.id,
//                       status: alert.status,
//                       row: alert.row_number,
//                       score: alert.model_score,
//                       severity: alert.severity,
//                       similarity_to_normal: alert.similarity_to_normal,
//                       similarity_to_reference: alert.similarity_to_normal,
//                     },
//                   })}
//                 />
//               </div>
//             )}

//             {/* ---------- PERSISTENT HISTORY ---------- */}
//             {tab === 'history' && (
//               <div role="tabpanel" id="panel-history" aria-labelledby="tab-history">
//                 {history.length === 0 ? (
//                   <div className="empty">
//                     <strong>No scans yet</strong>
//                     <span>Completed scans are stored in the backend database and remain available after refresh.</span>
//                   </div>
//                 ) : (
//                   <>
//                     <div className="toolbar">
//                       <p className="note note--flush">Persistent scan summaries. Detailed CSV records remain on your device unless exported.</p>
//                       <button type="button" className="btn-ghost" onClick={handleClearHistory}>Clear history &amp; alerts</button>
//                     </div>
//                     <HistoryTable history={history} />
//                   </>
//                 )}
//               </div>
//             )}
//           </section>
//         </div>
//       </main>

//       {/* INSPECT MODAL */}
//       {selectedThreat && (
//         <div className="modal-backdrop" onClick={() => setSelectedThreat(null)}>
//           <div
//             className="modal"
//             role="dialog"
//             aria-modal="true"
//             aria-labelledby="inspector-title"
//             onClick={(e) => e.stopPropagation()}
//           >
//             <div className="modal-head">
//               <h3 className="panel-title" id="inspector-title">Network flow inspector</h3>
//               <button type="button" className="modal-close" aria-label="Close inspector" onClick={() => setSelectedThreat(null)}>
//                 &times;
//               </button>
//             </div>

//             <div className="modal-body">
//               {selectedThreat.meta && (
//                 <>
//                   <div className="inspect-summary">
//                     <SeverityBadge severity={selectedThreat.meta.severity} />
//                     <span>Model score <strong>{selectedThreat.meta.score.toFixed(3)}</strong></span>
//                     <span>Similarity to reference profile <strong>{(selectedThreat.meta.similarity_to_reference ?? selectedThreat.meta.similarity_to_normal).toFixed(3)}</strong></span>
//                     <span>CSV row <strong>{num(selectedThreat.meta.row)}</strong></span>
//                     {selectedThreat.meta.alert_id && <span>Alert ID <strong>#{selectedThreat.meta.alert_id}</strong></span>}
//                     {selectedThreat.meta.status && <span>Status <strong>{selectedThreat.meta.status}</strong></span>}
//                   </div>
//                   {(selectedThreat.meta.source_ip || selectedThreat.meta.destination_ip) && (
//                     <div className="inspect-correlation">
//                       <h4>Related traffic context</h4>
//                       <p>Source: <strong>{selectedThreat.meta.source_ip || 'Not present'}</strong> · Destination: <strong>{selectedThreat.meta.destination_ip || 'Not present'}</strong></p>
//                       <p>Threat records sharing source: <strong>{num(selectedThreat.meta.related_source_alerts || 0)}</strong> · sharing destination: <strong>{num(selectedThreat.meta.related_destination_alerts || 0)}</strong></p>
//                       <p className="note">This is post-detection correlation across the uploaded CSV, not proof that the IP is malicious.</p>
//                     </div>
//                   )}
//                   {selectedThreat.meta.unusual_events.length > 0 && (
//                     <div className="inspect-events">
//                       <h4>Most unusual events compared with normal traffic</h4>
//                       <div className="chips">
//                         {selectedThreat.meta.unusual_events.map((ev) => (
//                           <span className="chip" key={ev}>
//                             <span className="chip-val">{ev}</span>
//                           </span>
//                         ))}
//                       </div>
//                       <p>
//                         These vectorized event features are greater than the stored reference basepoint.
//                         They describe differences from the reference profile, not the model&apos;s internal reasoning.
//                       </p>
//                     </div>
//                   )}
//                 </>
//               )}
//               {Object.entries(selectedThreat.data).map(([key, val]) => (
//                 <div key={key} className="kv-row">
//                   <span className="kv-key">{key}</span>
//                   <span className="kv-val">{val !== null ? String(val) : 'null'}</span>
//                 </div>
//               ))}
//             </div>

//             <div className="modal-foot modal-foot--actions">
//               {selectedThreat.meta?.alert_id && (
//                 <>
//                   <button type="button" className="btn-ghost" disabled={statusBusyId === selectedThreat.meta.alert_id} onClick={() => handleAlertStatus(selectedThreat.meta.alert_id, 'reviewed')}>Mark reviewed</button>
//                   <button type="button" className="btn-ghost" disabled={statusBusyId === selectedThreat.meta.alert_id} onClick={() => handleAlertStatus(selectedThreat.meta.alert_id, 'resolved')}>Resolve alert</button>
//                 </>
//               )}
//               <button type="button" className="scan-btn" onClick={() => setSelectedThreat(null)}>Close inspector</button>
//             </div>
//           </div>
//         </div>
//       )}
//     </div>
//   );
// }



// //////UpdatedV3 glicchy frontend
// import React, { useState, useMemo, useEffect, useCallback } from 'react';
// import axios from 'axios';
// import './App1.css';

// // Always use the local FastAPI backend during `npm run dev`.
// // In a production build, use VITE_API_URL; otherwise fall back to the deployed API.
// const API_URL = (
//   import.meta.env.DEV
//     ? 'http://127.0.0.1:8000'
//     : (import.meta.env.VITE_API_URL || 'https://cybersecurity-ann-api.onrender.com')
// ).trim().replace(/\/+$/, '');

// // Visible in the browser console so you can confirm the exact target being called.
// console.info('[AI-SIEM] API base URL:', API_URL);

// const API_HOST = API_URL.replace(/^https?:\/\//, '');
// const API_URL_MISSING = import.meta.env.PROD && !/^https:\/\//i.test(API_URL);
// const MAX_UPLOAD_MB = Number(import.meta.env.VITE_MAX_UPLOAD_MB || 30);
// const PAGE_SIZES = [10, 25, 50, 100];
// const SEV_RANK = { high: 3, medium: 2, low: 1 };

// const DATASETS = [
//   { value: 'cicids2017', label: 'CICIDS2017 (Network Flows)' },
//   { value: 'nsl_kdd', label: 'NSL-KDD (Signatures)' },
//   { value: 'unsw_nb15', label: 'UNSW-NB15 (Modern Threats)' },
// ];

// const MODELS = [
//   { value: 'fcnn', label: 'FCNN (Deep Neural Net)' },
//   { value: 'cnn', label: '1D-CNN (Spatial Extraction)' },
//   { value: 'lstm', label: 'LSTM (Temporal Sequence)' },
//   { value: 'random_forest', label: 'Random Forest' },
//   { value: 'decision_tree', label: 'Decision Tree' },
//   { value: 'svm', label: 'Support Vector Machine' },
//   { value: 'knn', label: 'K-Nearest Neighbors' },
//   { value: 'naive_bayes', label: 'Naive Bayes' },
// ];

// const DATASET_SHORT = { cicids2017: 'CICIDS2017', nsl_kdd: 'NSL-KDD', unsw_nb15: 'UNSW-NB15' };
// const MODEL_SHORT = {
//   fcnn: 'FCNN', cnn: '1D-CNN', lstm: 'LSTM', random_forest: 'Random Forest',
//   decision_tree: 'Decision Tree', svm: 'SVM', knn: 'KNN', naive_bayes: 'Naive Bayes',
// };
// const TABS = [
//   ['feed', 'Threat feed'],
//   ['analytics', 'Analytics'],
//   ['compare', 'Model comparison'],
//   ['architecture', 'Architecture & contributions'],
//   ['alerts', 'Alert queue'],
//   ['history', 'Scan history'],
// ];

// /* ---------- helpers ---------- */
// const num = (n) => Number(n ?? 0).toLocaleString();

// const formatBytes = (b) =>
//   b < 1024 * 1024 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1024 / 1024).toFixed(1)} MB`;

// const isNil = (v) => v === null || v === undefined || v === '';

// function compareValues(a, b) {
//   if (isNil(a) || isNil(b)) return isNil(a) === isNil(b) ? 0 : isNil(a) ? -1 : 1;
//   const x = Number(a);
//   const y = Number(b);
//   if (!Number.isNaN(x) && !Number.isNaN(y)) return x - y;
//   return String(a).localeCompare(String(b));
// }

// function csvCell(v) {
//   if (v === null || v === undefined) return '';
//   let s = String(v);
//   // Log text can be attacker-controlled: stop spreadsheets from running it as a formula
//   if (typeof v === 'string' && /^[=+\-@]/.test(v) && Number.isNaN(Number(v))) s = `'${s}`;
//   return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
// }

// function downloadText(filename, text, mime) {
//   const url = URL.createObjectURL(new Blob([text], { type: mime }));
//   const a = document.createElement('a');
//   a.href = url;
//   a.download = filename;
//   document.body.appendChild(a);
//   a.click();
//   a.remove();
//   URL.revokeObjectURL(url);
// }

// function toTimestamp(v) {
//   if (isNil(v)) return NaN;
//   if (typeof v === 'number') return v >= 1e11 ? v : v >= 1e9 ? v * 1000 : NaN; // epoch ms / s
//   return Date.parse(String(v));
// }

// function buildTimeline(threats, cols, bins = 24) {
//   for (const col of cols.filter((c) => /time|date|stamp/i.test(c))) {
//     const stamps = [];
//     for (const t of threats) {
//       const ts = toTimestamp(t.data[col]);
//       if (!Number.isNaN(ts)) stamps.push(ts);
//     }
//     if (stamps.length < 2 || stamps.length < threats.length * 0.8) continue;
//     let min = Infinity;
//     let max = -Infinity;
//     for (const ts of stamps) {
//       if (ts < min) min = ts;
//       if (ts > max) max = ts;
//     }
//     if (min === max) continue;
//     const counts = new Array(bins).fill(0);
//     for (const ts of stamps) {
//       counts[Math.min(bins - 1, Math.floor(((ts - min) / (max - min)) * bins))] += 1;
//     }
//     return { col, min, max, counts };
//   }
//   return null;
// }

// function findCategoricalCols(threats, cols) {
//   const sample = threats.slice(0, 5000);
//   return cols.filter((c) => {
//     if (c === 'predicted_status') return false;
//     const seen = new Set();
//     for (const t of sample) seen.add(String(t.data[c]));
//     if (sample.length > 1 && seen.size < 2) return false; // a constant column says nothing
//     if (sample.length >= 3 && seen.size === sample.length) return false; // looks like an ID
//     return seen.size <= 25 || seen.size <= sample.length * 0.5; // includes repeated ports and IPs
//   });
// }

// function parseCsvLine(line) {
//   const out = [];
//   let cur = '';
//   let quoted = false;
//   for (let i = 0; i < line.length; i += 1) {
//     const ch = line[i];
//     if (quoted) {
//       if (ch === '"') {
//         if (line[i + 1] === '"') {
//           cur += '"';
//           i += 1;
//         } else quoted = false;
//       } else cur += ch;
//     } else if (ch === '"') quoted = true;
//     else if (ch === ',') {
//       out.push(cur);
//       cur = '';
//     } else cur += ch;
//   }
//   out.push(cur);
//   return out;
// }

// // Parse a full CSV document, including commas/newlines inside quoted cells.
// // This is used only when the user explicitly exports the complete scan result.
// function parseCsvDocument(text) {
//   const rows = [];
//   let row = [];
//   let field = '';
//   let quoted = false;
//   const source = String(text).replace(/^\uFEFF/, '');
//   for (let i = 0; i < source.length; i += 1) {
//     const ch = source[i];
//     if (quoted) {
//       if (ch === '"' && source[i + 1] === '"') {
//         field += '"';
//         i += 1;
//       } else if (ch === '"') quoted = false;
//       else field += ch;
//     } else if (ch === '"') quoted = true;
//     else if (ch === ',') {
//       row.push(field);
//       field = '';
//     } else if (ch === '\n') {
//       row.push(field.replace(/\r$/, ''));
//       if (row.some((value) => value !== '')) rows.push(row);
//       row = [];
//       field = '';
//     } else field += ch;
//   }
//   row.push(field.replace(/\r$/, ''));
//   if (row.some((value) => value !== '')) rows.push(row);
//   return rows;
// }

// async function readCsvHeader(file) {
//   const text = await file.slice(0, 256 * 1024).text();
//   return parseCsvLine(text.replace(/^\uFEFF/, '').split(/\r?\n/)[0]).map((c) => c.trim());
// }

// function errorMessage(err) {
//   const detail = err.response?.data?.detail;
//   if (typeof detail === 'string') return detail;
//   if (err.response?.status === 413) return 'The file is too large for the server.';
//   if (err.response) return 'The server rejected this request. Check the dataset, model and CSV file.';
//   if (err.code === 'ECONNABORTED') return 'The request timed out. The server may be starting up, so try again in a minute.';
//   return `Could not reach the backend at ${API_HOST}. If it is on a free plan it may still be waking up, so wait a minute and retry.`;
// }

// function topCounts(threats, col, n = 8) {
//   const m = new Map();
//   threats.forEach((t) => {
//     const k = String(t.data[col]);
//     m.set(k, (m.get(k) || 0) + 1);
//   });
//   return [...m.entries()]
//     .sort((a, b) => b[1] - a[1])
//     .slice(0, n)
//     .map(([label, value]) => ({ label, value }));
// }

// /* ---------- small presentational pieces ---------- */
// function SeverityBadge({ severity }) {
//   if (!severity) return <span className="badge-threat">Threat detected</span>;
//   return <span className={`sev sev--${severity}`}>{severity}</span>;
// }

// function SortHeader({ k, label, sortKey, sortDir, onSort }) {
//   const active = sortKey === k;
//   return (
//     <th aria-sort={active ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}>
//       <button type="button" className="th-btn" onClick={() => onSort(k)}>
//         <span>{label}</span>
//         <span className="th-arrow" aria-hidden="true">
//           {active ? (sortDir === 'asc' ? '▲' : '▼') : '↕'}
//         </span>
//       </button>
//     </th>
//   );
// }

// function BarList({ items }) {
//   const max = Math.max(1, ...items.map((i) => i.value));
//   return (
//     <ul className="bars">
//       {items.map((i) => (
//         <li key={i.label}>
//           <span className="bar-label" title={i.label}>{i.label}</span>
//           <span className="bar-track">
//             <span
//               className="bar-fill"
//               style={{ width: `${(i.value / max) * 100}%`, ...(i.color ? { '--bar': i.color } : {}) }}
//             />
//           </span>
//           <span className="bar-value">{num(i.value)}</span>
//         </li>
//       ))}
//     </ul>
//   );
// }

// function MetricsPanel({ metrics }) {
//   const pct = (value) => (value == null ? 'N/A' : `${(Number(value) * 100).toFixed(2)}%`);
//   const cm = metrics.confusion_matrix || { tn: 0, fp: 0, fn: 0, tp: 0 };
//   const values = [
//     ['Accuracy', metrics.accuracy],
//     ['Precision', metrics.precision],
//     ['Recall / TPR', metrics.tpr ?? metrics.recall],
//     ['F1 score', metrics.f1],
//     ['False positive rate', metrics.fpr],
//     ['Specificity', metrics.specificity],
//     ['Balanced accuracy', metrics.balanced_accuracy],
//     ['ROC-AUC', metrics.roc_auc],
//     ['PR-AUC', metrics.pr_auc],
//     ['MCC', metrics.mcc],
//   ];
//   return (
//     <>
//       <div className="metric-grid">
//         {values.map(([label, value]) => (
//           <div className="metric" key={label}>
//             <span className="metric-label">{label}</span>
//             <strong className="metric-value">{label === 'MCC' && value != null ? Number(value).toFixed(3) : pct(value)}</strong>
//           </div>
//         ))}
//       </div>
//       <div className="cm" role="group" aria-label="Confusion matrix">
//         <span />
//         <span className="cm-head">Predicted normal</span>
//         <span className="cm-head">Predicted attack</span>
//         <span className="cm-head">Actual normal</span>
//         <span className="cm-cell cm-cell--ok">{num(cm.tn)}<small>true negatives</small></span>
//         <span className="cm-cell cm-cell--bad">{num(cm.fp)}<small>false alarms</small></span>
//         <span className="cm-head">Actual attack</span>
//         <span className="cm-cell cm-cell--bad">{num(cm.fn)}<small>missed attacks</small></span>
//         <span className="cm-cell cm-cell--ok">{num(cm.tp)}<small>true positives</small></span>
//       </div>
//       <p className="note">
//         Calculated on {num(metrics.labelled_records)} labelled rows using the &quot;{metrics.label_column}&quot; column.
//         ROC-AUC and PR-AUC require both classes and a usable continuous model score. MCC ranges from -1 to +1.
//       </p>
//     </>
//   );
// }


// function ConsensusThreatRecords({ data }) {
//   // All categories are displayed at once in the requested order:
//   // 1) Attack majority, 2) exact 50/50 review, 3) Normal majority.
//   const [search, setSearch] = useState('');
//   const consensus = data.consensus || {};
//   const groups = [
//     {
//       key: 'threat', title: 'Threat records', badge: 'ATTACK MAJORITY',
//       description: 'More than half of the successful models voted Attack. Unanimous rows (all models) are marked separately.',
//       records: data.threat_records || [], total: Number(consensus.attack_majority_records || 0),
//       className: 'consensus-group--threat',
//     },
//     {
//       key: 'review', title: '50/50 chance — Review records', badge: 'TIED VOTE',
//       description: 'Exactly half the models voted Attack and half voted Normal. These are ambiguous model-vote results and need manual review.',
//       records: data.review_records || [], total: Number(consensus.tie_records || 0),
//       className: 'consensus-group--review',
//     },
//     {
//       key: 'normal', title: 'Normal records', badge: 'NORMAL MAJORITY',
//       description: 'More than half the successful models voted Normal. Rows where all models voted Normal are marked unanimous normal.',
//       records: data.normal_records || [], total: Number(consensus.normal_majority_records || 0),
//       className: 'consensus-group--normal',
//     },
//   ];

//   const matches = (item) => {
//     if (!search.trim()) return true;
//     const haystack = [item.row, item.models_voting_attack?.join(' '), item.models_voting_normal?.join(' '),
//       JSON.stringify(item.record || {}), item.actual_label, item.decision].join(' ').toLowerCase();
//     return haystack.includes(search.trim().toLowerCase());
//   };

//   const exportGroup = (group, records) => {
//     if (!records.length) return;
//     const featureKeys = [...new Set(records.flatMap((item) => Object.keys(item.record || {})))];
//     const headers = ['csv_row', 'group', 'attack_votes', 'normal_votes', 'models_compared', 'agreement_pct',
//       'models_voting_attack', 'models_voting_normal', 'actual_label', ...featureKeys];
//     const rows = records.map((item) => [item.row, item.decision, item.attack_votes, item.normal_votes,
//       item.models_compared, item.agreement_pct, (item.models_voting_attack || []).join('; '),
//       (item.models_voting_normal || []).join('; '), item.actual_label ?? '', ...featureKeys.map((k) => item.record?.[k] ?? '')]);
//     const csv = [headers, ...rows].map((row) => row.map(csvCell).join(',')).join('\r\n');
//     downloadText(`ai-siem-${group.key}-consensus-records.csv`, csv, 'text/csv;charset=utf-8');
//   };

//   const inspect = (item) => (
//     <details className="consensus-inspect-details" key={`inspect-${item.row}`}>
//       <summary>Inspect</summary>
//       <div className="consensus-inspect-body">
//         <strong>Vote summary</strong>
//         <p>{item.attack_votes} Attack / {item.normal_votes} Normal ({item.models_compared} models) — {item.agreement_pct}% agreement</p>
//         <strong>Individual model votes</strong>
//         <div className="vote-chip-list">
//           {Object.entries(item.model_votes || {}).map(([model, vote]) => (
//             <span key={model} className={`vote-chip ${vote === 'Attack' ? 'vote-chip--attack' : 'vote-chip--normal'}`}>{model}: {vote}</span>
//           ))}
//         </div>
//         <strong>Original CSV features</strong>
//         <div className="consensus-feature-list">
//           {Object.entries(item.record || {}).map(([key, value]) => (
//             <div key={key}><span>{key}</span><b>{value == null ? '—' : String(value)}</b></div>
//           ))}
//         </div>
//         {item.actual_label != null && <p><strong>Actual label:</strong> {String(item.actual_label)}</p>}
//       </div>
//     </details>
//   );

//   const renderGroup = (group) => {
//     const filtered = group.records.filter(matches);
//     const recordColumns = Object.keys(group.records[0]?.record || {});
//     const chooseColumn = (regex) => recordColumns.find((col) => regex.test(col));
//     const preferred = [chooseColumn(/source.?ip|srcip|src(_ip)?$/i), chooseColumn(/destination.?ip|dstip|dst(_ip)?$/i),
//       chooseColumn(/destination.?port|dst.?port/i), chooseColumn(/flow.?duration/i), chooseColumn(/total.?fwd.?packets/i)].filter(Boolean);
//     const columns = [...new Set(preferred.length ? preferred : recordColumns.slice(0, 3))].slice(0, 4);
//     return (
//       <section className={`consensus-record-group ${group.className}`} key={group.key}>
//         <div className="consensus-record-group-head">
//           <div><h4>{group.title} <span className="consensus-group-badge">{group.badge}</span></h4><p>{group.description}</p></div>
//           <strong className="consensus-group-count">{num(group.total)} records</strong>
//         </div>
//         {group.total > group.records.length && <p className="consensus-preview-note">Showing {num(group.records.length)} of {num(group.total)} rows (API preview cap).</p>}
//         {!filtered.length ? (
//           <div className="empty"><strong>{group.total ? 'No matching records' : 'No records in this category'}</strong><span>{group.total ? 'Try a different search term.' : 'No CSV rows matched this voting category.'}</span></div>
//         ) : (
//           <div className="table-wrap consensus-records-table-wrap">
//             <table className="data-table consensus-records-table">
//               <thead><tr><th>CSV row</th><th>Model votes</th><th>Models voting Attack</th>{columns.map((c) => <th key={c}>{c}</th>)}<th>Actual label</th><th>Inspect record</th></tr></thead>
//               <tbody>{filtered.map((item) => (
//                 <tr key={`${group.key}-${item.row}`}>
//                   <td><strong>#{num(item.row)}</strong></td>
//                   <td><span className={`vote-pill ${item.attack_votes === item.models_compared ? 'vote-pill--unanimous' : item.decision === 'majority_attack' ? 'vote-pill--majority' : 'vote-pill--review'}`}>{item.attack_votes}/{item.models_compared} Attack</span>
//                     <small className="vote-subtext">{item.normal_votes} Normal · {item.agreement_pct}% agreement</small>
//                     {item.attack_votes === item.models_compared && <small className="vote-subtext">Unanimous threat</small>}
//                     {group.key === 'normal' && item.normal_votes === item.models_compared && <small className="vote-subtext">Unanimous normal</small>}
//                   </td>
//                   <td className="vote-model-list">{(item.models_voting_attack || []).join(', ') || 'None'}</td>
//                   {columns.map((c) => <td key={c} title={String(item.record?.[c] ?? '')}>{item.record?.[c] == null ? '—' : String(item.record[c])}</td>)}
//                   <td>{item.actual_label == null ? 'Not supplied' : String(item.actual_label)}</td><td>{inspect(item)}</td>
//                 </tr>
//               ))}</tbody>
//             </table>
//           </div>
//         )}
//         <button type="button" className="btn-ghost btn-ghost--accent consensus-group-export" onClick={() => exportGroup(group, filtered)} disabled={!filtered.length}>Export this group CSV</button>
//       </section>
//     );
//   };


//   return (
//     <section className="consensus-records-panel">
//       <div className="consensus-records-heading"><div><h3 className="card-title">Consensus classification of individual CSV records</h3><p className="note note--flush">Every model evaluated the same CSV records. Categories are listed in order: Attack majority, 50/50 review, then Normal majority.</p></div><span className="tag tag-hot">{consensus.models_compared || 0} successful models</span></div>
//       <div className="consensus-records-toolbar"><p className="note note--flush">Unanimous Attack is highlighted as the strongest agreement signal. A model vote is not ground-truth proof of malicious traffic.</p><div className="consensus-record-actions"><input className="search-input" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search row, IP, port, model..." aria-label="Search consensus record groups" /></div></div>
//       {groups.map(renderGroup)}
//       <p className="consensus-caveat">Interpretation: Attack/Normal categories use the majority vote. Exactly 50% Attack votes are marked Review. Unanimous agreement is a strong signal, not proof; validate with labels and analyst investigation.</p>
//     </section>
//   );
// }

// function CompareTable({ data }) {
//   const ag = data.agreement;
//   const consensus = data.consensus;
//   const hasMetrics = data.models.some((model) => model.metrics);
//   return (
//     <>
//       <div className="run-info">
//         <span className="tag">{DATASET_SHORT[data.dataset] || data.dataset}</span>
//         <span className="tag">{data.file}</span>
//         <span className="tag">{num(data.total_records)} records</span>
//       </div>
//       {consensus && (
//         <section className="consensus-panel">
//           <div className="card-head">
//             <div>
//               <h3 className="card-title">AI consensus detection</h3>
//               <p className="note note--flush">All models analyze the same CSV rows. Unanimous Attack is separated from majority-only Attack and rows needing review.</p>
//             </div>
//             <span className="tag tag-hot">{consensus.models_compared} models</span>
//           </div>
//           <div className="consensus-grid">
//             <div className="consensus-stat consensus-stat--confirmed"><span>Unanimous threats (all models)</span><strong>{num(consensus.unanimous_threats)}</strong></div>
//             <div className="consensus-stat"><span>Majority-only threats</span><strong>{num(consensus.majority_only_threats)}</strong></div>
//             <div className="consensus-stat"><span>All-model normal</span><strong>{num(consensus.unanimous_normal)}</strong></div>
//             <div className="consensus-stat"><span>Split / review</span><strong>{num(consensus.records_requiring_review)}</strong></div>
//             <div className="consensus-stat"><span>Tied votes</span><strong>{num(consensus.tie_records)}</strong></div>
//             <div className="consensus-stat"><span>Majority agreement</span><strong>{consensus.average_majority_agreement_pct}%</strong></div>
//           </div>
//           {consensus.metrics_excluding_ties && (
//             <div className="consensus-metrics">
//               <span>Consensus F1: <strong>{(consensus.metrics_excluding_ties.f1 * 100).toFixed(2)}%</strong></span>
//               <span>Consensus FPR: <strong>{(consensus.metrics_excluding_ties.fpr * 100).toFixed(2)}%</strong></span>
//               <span>Evaluated rows (ties excluded): <strong>{num(consensus.metrics_excluding_ties.labelled_records)}</strong></span>
//             </div>
//           )}
//         </section>
//       )}
//       {consensus && (
//         <ConsensusThreatRecords data={data} />
//       )}
//       {ag && (
//         <div className="agree">
//           <div className="agree-bar" role="img" aria-label="How many records the models agree on">
//             <span className="agree-seg agree-seg--threat" style={{ flexGrow: ag.unanimous_threat }} />
//             <span className="agree-seg agree-seg--split" style={{ flexGrow: ag.split }} />
//             <span className="agree-seg agree-seg--normal" style={{ flexGrow: ag.unanimous_normal }} />
//           </div>
//           <ul className="agree-legend">
//             <li><i className="dot dot--threat" />All models flag threat: {num(ag.unanimous_threat)}</li>
//             <li><i className="dot dot--split" />Models disagree: {num(ag.split)}</li>
//             <li><i className="dot dot--normal" />All models see normal: {num(ag.unanimous_normal)}</li>
//           </ul>
//           <p className="note">Average majority agreement: {ag.average_majority_agreement_pct}%</p>
//         </div>
//       )}
//       <div className="table-wrap">
//         <table className="data-table">
//           <thead>
//             <tr>
//               <th>Model</th><th className="is-num">Threats</th><th className="is-num">Threat rate</th>
//               <th className="is-num">Time</th>{hasMetrics && <th className="is-num">F1</th>}
//               {hasMetrics && <th className="is-num">FPR</th>}
//               <th className="is-num">Agreement (non-ties)</th>
//             </tr>
//           </thead>
//           <tbody>
//             {data.models.map((model) => model.status === 'ok' ? (
//               <tr key={model.model}>
//                 <td>{MODEL_SHORT[model.model] || model.model}</td>
//                 <td className="is-num">{num(model.threats)}</td>
//                 <td className="is-num">{model.threat_rate}%</td>
//                 <td className="is-num">{model.seconds}s</td>
//                 {hasMetrics && <td className="is-num">{model.metrics ? `${(model.metrics.f1 * 100).toFixed(2)}%` : 'N/A'}</td>}
//                 {hasMetrics && <td className="is-num">{model.metrics?.fpr != null ? `${(model.metrics.fpr * 100).toFixed(2)}%` : 'N/A'}</td>}
//                 <td className="is-num">{model.agrees_with_majority != null ? `${model.agrees_with_majority}%` : 'N/A'}</td>
//               </tr>
//             ) : (
//               <tr key={model.model}><td>{MODEL_SHORT[model.model] || model.model}</td><td className="is-error" colSpan={hasMetrics ? 6 : 4}>Could not run: {model.detail}</td></tr>
//             ))}
//           </tbody>
//         </table>
//       </div>
//       {data.review_records?.length > 0 && (
//         <div className="review-list">
//           <h3 className="card-title">Records requiring review (sample)</h3>
//           <p className="note">Showing up to {num(data.review_records.length)} non-unanimous records, ordered by closest vote split.</p>
//           <div className="table-wrap">
//             <table className="data-table">
//               <thead><tr><th>CSV row</th><th>Attack votes</th><th>Normal votes</th><th>Agreement</th><th>Consensus</th></tr></thead>
//               <tbody>{data.review_records.map((item) => (
//                 <tr key={item.row}>
//                   <td>#{item.row}</td><td className="is-num">{item.attack_votes}</td>
//                   <td className="is-num">{item.normal_votes}</td><td className="is-num">{item.agreement_pct}%</td>
//                   <td><span className={`status-pill status-pill--${item.decision}`}>{item.decision}</span></td>
//                 </tr>
//               ))}</tbody>
//             </table>
//           </div>
//         </div>
//       )}
//     </>
//   );
// }

// function HistoryTable({ history }) {
//   return (
//     <div className="table-wrap">
//       <table className="data-table">
//         <thead><tr><th>Time</th><th>Dataset</th><th>Model</th><th>File</th><th className="is-num">Records</th><th className="is-num">Threats</th><th className="is-num">Threat rate</th><th className="is-num">Time</th></tr></thead>
//         <tbody>{history.map((item) => {
//           const total = Number(item.total_records ?? item.total ?? 0);
//           const threats = Number(item.detected_threats ?? item.threats ?? 0);
//           const rate = total ? (100 * threats / total) : 0;
//           const created = item.created_at ? new Date(item.created_at) : (item.at ? new Date(item.at) : null);
//           return (
//             <tr key={item.id}>
//               <td>{created && !Number.isNaN(created.getTime()) ? created.toLocaleString() : '—'}</td>
//               <td>{DATASET_SHORT[item.dataset] || item.dataset}</td>
//               <td>{MODEL_SHORT[item.model] || item.model}</td>
//               <td className="cell-file" title={item.filename || item.fileName}>{item.filename || item.fileName || '—'}</td>
//               <td className="is-num">{num(total)}</td><td className="is-num">{num(threats)}</td>
//               <td className="is-num">{rate.toFixed(1)}%</td><td className="is-num">{Number(item.elapsed_seconds || 0).toFixed(2)}s</td>
//             </tr>
//           );
//         })}</tbody>
//       </table>
//     </div>
//   );
// }

// function AlertsTable({ alerts, onStatusChange, statusBusyId, onInspect }) {
//   if (!alerts.length) return <div className="empty"><strong>No stored alerts</strong><span>Run a scan to create persistent alert records.</span></div>;
//   return (
//     <div className="table-wrap">
//       <table className="data-table">
//         <thead><tr><th>Alert</th><th>Time</th><th>Dataset / model</th><th>CSV row</th><th>Severity</th><th className="is-num">Score</th><th>Source IP</th><th>Destination IP</th><th>Status</th><th>Update</th><th>Inspect</th></tr></thead>
//         <tbody>{alerts.map((alert) => (
//           <tr key={alert.id}>
//             <td>#{alert.id}</td><td>{new Date(alert.created_at).toLocaleString()}</td>
//             <td>{DATASET_SHORT[alert.dataset] || alert.dataset} / {MODEL_SHORT[alert.model] || alert.model}</td>
//             <td>#{alert.row_number}</td><td><span className={`sev sev--${alert.severity}`}>{alert.severity}</span></td>
//             <td className="is-num">{Number(alert.model_score).toFixed(3)}</td>
//             <td>{alert.source_ip || '—'}</td><td>{alert.destination_ip || '—'}</td>
//             <td><span className={`status-pill status-pill--${alert.status}`}>{alert.status}</span></td>
//             <td>
//               <select className="field-input select-sm" value={alert.status} disabled={statusBusyId === alert.id} onChange={(event) => onStatusChange(alert.id, event.target.value)} aria-label={`Update alert ${alert.id} status`}>
//                 <option value="new">New</option><option value="reviewed">Reviewed</option><option value="resolved">Resolved</option>
//               </select>
//             </td>
//             <td><button type="button" className="btn-ghost" onClick={() => onInspect(alert)}>Inspect</button></td>
//           </tr>
//         ))}</tbody>
//       </table>
//     </div>
//   );
// }

// /* ---------- main app ---------- */
// export default function App() {
//   const [dataset, setDataset] = useState('cicids2017');
//   const [modelType, setModelType] = useState('fcnn');
//   const [file, setFile] = useState(null);
//   const [loading, setLoading] = useState(false);
//   const [result, setResult] = useState(null);
//   const [lastRun, setLastRun] = useState(null);
//   const [error, setError] = useState(null);
//   const [selectedThreat, setSelectedThreat] = useState(null);
//   const [searchTerm, setSearchTerm] = useState('');
//   const [toast, setToast] = useState(null);
//   const [engine, setEngine] = useState('checking');
//   const [tab, setTab] = useState('feed');
//   const [sortKey, setSortKey] = useState('@score');
//   const [sortDir, setSortDir] = useState('desc');
//   const [page, setPage] = useState(1);
//   const [pageSize, setPageSize] = useState(25);
//   const [visibleCols, setVisibleCols] = useState(null);
//   const [showColMenu, setShowColMenu] = useState(false);
//   const [catCol, setCatCol] = useState(null);
//   const [compareResult, setCompareResult] = useState(null);
//   const [comparing, setComparing] = useState(false);
//   const [compareError, setCompareError] = useState(null);
//   const [history, setHistory] = useState([]);
//   const [alerts, setAlerts] = useState([]);
//   const [alertsLoading, setAlertsLoading] = useState(false);
//   const [statusBusyId, setStatusBusyId] = useState(null);
//   const [alertStatusFilter, setAlertStatusFilter] = useState('all');
//   const [profile, setProfile] = useState(null);
//   const [profileLoading, setProfileLoading] = useState(false);
//   const [sevFilter, setSevFilter] = useState('all');
//   const [schemaCheck, setSchemaCheck] = useState(null);
//   const [backendOutdated, setBackendOutdated] = useState(false);

//   const notify = (msg) => {
//     setToast(msg);
//     setTimeout(() => setToast(null), 3500);
//   };

//   // Real backend status. The long timeout covers free-tier cold starts (30-60 s).
//   const checkEngine = useCallback(() => {
//     setEngine('checking');
//     axios
//       .get(`${API_URL}/health`, { timeout: 70000 })
//       .then(() => {
//         setEngine('online');
//         // Only the current backend answers "/" with this service name; older ones return 404
//         axios
//           .get(`${API_URL}/`, { timeout: 15000 })
//           .then((r) => setBackendOutdated(!String(r.data?.version || '').startsWith('4.')))
//           .catch(() => setBackendOutdated(true));
//       })
//       .catch((err) => setEngine(err.response ? 'online' : 'offline'));
//   }, []);

//   const refreshHistory = useCallback(async () => {
//     try {
//       const response = await axios.get(`${API_URL}/history?limit=50`, { timeout: 30000 });
//       setHistory(response.data.items || []);
//     } catch (err) {
//       console.warn('[AI-SIEM] Could not load persistent scan history:', err.message);
//     }
//   }, []);

//   const refreshAlerts = useCallback(async () => {
//     setAlertsLoading(true);
//     try {
//       const response = await axios.get(`${API_URL}/alerts?limit=250`, { timeout: 30000 });
//       setAlerts(response.data.items || []);
//     } catch (err) {
//       console.warn('[AI-SIEM] Could not load persistent alerts:', err.message);
//     } finally {
//       setAlertsLoading(false);
//     }
//   }, []);

//   useEffect(() => {
//     checkEngine();
//     refreshHistory();
//     refreshAlerts();
//   }, [checkEngine, refreshHistory, refreshAlerts]);

//   // Ask the backend to profile a newly selected CSV before the expensive model scan.
//   useEffect(() => {
//     if (!file) {
//       setProfile(null);
//       return undefined;
//     }
//     let cancelled = false;
//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('file', file);
//     setProfileLoading(true);
//     axios.post(`${API_URL}/inspect`, formData, { timeout: 90000 })
//       .then((response) => {
//         if (!cancelled) setProfile(response.data);
//       })
//       .catch((err) => {
//         if (!cancelled) setProfile({ error: errorMessage(err) });
//       })
//       .finally(() => {
//         if (!cancelled) setProfileLoading(false);
//       });
//     return () => { cancelled = true; };
//   }, [file, dataset]);

//   // Escape closes the inspector and the column menu
//   useEffect(() => {
//     if (!selectedThreat && !showColMenu) return undefined;
//     const onKey = (e) => {
//       if (e.key === 'Escape') {
//         setSelectedThreat(null);
//         setShowColMenu(false);
//       }
//     };
//     window.addEventListener('keydown', onKey);
//     return () => window.removeEventListener('keydown', onKey);
//   }, [selectedThreat, showColMenu]);

//   // Compare the CSV header with the columns the chosen dataset's model needs
//   useEffect(() => {
//     if (!file) {
//       setSchemaCheck(null);
//       return undefined;
//     }
//     let cancelled = false;
//     (async () => {
//       try {
//         const [{ data }, header] = await Promise.all([
//           axios.get(`${API_URL}/schema/${dataset}`, { timeout: 90000 }),
//           readCsvHeader(file),
//         ]);
//         if (cancelled) return;
//         const have = new Set(header);
//         setSchemaCheck({
//           dataset,
//           required: data.required_columns.length,
//           missing: data.required_columns.filter((c) => !have.has(c)),
//         });
//       } catch {
//         if (!cancelled) setSchemaCheck(null); // older backend or unreadable file: skip the check
//       }
//     })();
//     return () => {
//       cancelled = true;
//     };
//   }, [file, dataset]);

//   const handleFile = (e) => {
//     const f = e.target.files[0];
//     if (!f) return;
//     if (!f.name.toLowerCase().endsWith('.csv')) {
//       setError('Only .csv files are supported. Export your security logs as CSV and try again.');
//       return;
//     }
//     if (f.size > MAX_UPLOAD_MB * 1024 * 1024) {
//       setError(`This file is ${formatBytes(f.size)}. The upload limit is ${MAX_UPLOAD_MB} MB.`);
//       return;
//     }
//     setError(null);
//     setFile(f);
//     setProfile(null);
//     setResult(null);
//     setCompareResult(null);
//     setCompareError(null);
//   };

//   const handleScan = async (e) => {
//     e.preventDefault();
//     if (!file) {
//       setError('Please upload a valid security log CSV file.');
//       return;
//     }

//     setLoading(true);
//     setError(null);
//     setResult(null);
//     setSelectedThreat(null);

//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('model_type', modelType);
//     formData.append('file', file);

//     try {
//       // Do not attach onUploadProgress here. Some browsers trigger a CORS
//       // preflight for upload progress listeners; diagnose/favor mobile compatibility.
//       const response = await axios.post(`${API_URL}/predict`, formData, {
//         timeout: 600000,
//       });
//       const data = response.data;
//       const hasScores = Array.isArray(data.threat_meta) && data.threat_meta.length > 0;

//       setResult(data);
//       setSearchTerm('');
//       setSevFilter('all');
//       setPage(1);
//       setVisibleCols(null);
//       setCatCol(null);
//       setSortKey(hasScores ? '@score' : '@row');
//       setSortDir(hasScores ? 'desc' : 'asc');
//       setLastRun({ dataset, model: modelType, fileName: file.name, scanId: data.scan_id });
//       setEngine('online');
//       await Promise.all([refreshHistory(), refreshAlerts()]);
//       notify(`Scan #${data.scan_id} completed and saved to scan history.`);
//     } catch (error) {
//       console.error("Prediction request failed:", error);
//       console.error("Request URL:", error.config?.url || `${API_URL}/predict`);
//       console.error("HTTP status:", error.response?.status);
//       console.error("Server response:", error.response?.data);
//       console.error("Error message:", error.message);

//       setError(
//         error.response
//           ? `Backend returned HTTP ${error.response.status}: ${typeof error.response.data?.detail === 'string' ? error.response.data.detail : JSON.stringify(error.response.data || {})}`
//           : `Connection failed: ${error.message}. Request URL: ${error.config?.url || `${API_URL}/predict`}`
//       );
//       if (!error.response) setEngine('offline');
//     } finally {
//       setLoading(false);
//     }
//   };

//   const handleCompare = async () => {
//     if (!file) {
//       setCompareError('Upload a CSV log first, then run the comparison.');
//       return;
//     }
//     setComparing(true);
//     setCompareError(null);

//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('file', file);

//     try {
//       const response = await axios.post(`${API_URL}/compare`, formData, {
//         timeout: 1200000,
//       });
//       setCompareResult({ ...response.data, file: file.name });
//       notify('Model comparison completed.');
//     } catch (error) {
//       console.error("Model comparison request failed:", error);
//       console.error("Request URL:", error.config?.url || `${API_URL}/compare`);
//       console.error("HTTP status:", error.response?.status);
//       console.error("Server response:", error.response?.data);
//       console.error("Error message:", error.message);
//       setCompareError(
//         error.response
//           ? `Backend returned HTTP ${error.response.status}: ${typeof error.response.data?.detail === 'string' ? error.response.data.detail : JSON.stringify(error.response.data || {})}`
//           : `Connection failed: ${error.message}. Request URL: ${error.config?.url || `${API_URL}/compare`}`
//       );
//     } finally {
//       setComparing(false);
//     }
//   };

//   /* ----- derived data ----- */
//   const threats = useMemo(() => {
//     if (!result || !result.threat_details) return [];
//     const meta = result.threat_meta || [];
//     return result.threat_details.map((data, id) => ({ id, data, meta: meta[id] || null }));
//   }, [result]);

//   const hasMeta = threats.length > 0 && threats[0].meta !== null;
//   const allCols = useMemo(() => (threats.length ? Object.keys(threats[0].data) : []), [threats]);
//   const defaultCols = useMemo(
//     () => allCols.filter((c) => c !== 'predicted_status').slice(0, 3),
//     [allCols]
//   );
//   const shownCols = visibleCols ? allCols.filter((c) => visibleCols.includes(c)) : defaultCols;

//   const filteredThreats = useMemo(() => {
//     const q = searchTerm.trim().toLowerCase();
//     return threats.filter((t) => {
//       if (sevFilter !== 'all' && t.meta?.severity !== sevFilter) return false;
//       if (!q) return true;
//       return (
//         Object.values(t.data).some((val) => String(val).toLowerCase().includes(q)) ||
//         Boolean(t.meta && t.meta.severity.includes(q))
//       );
//     });
//   }, [threats, searchTerm, sevFilter]);

//   const sortedThreats = useMemo(() => {
//     const dir = sortDir === 'asc' ? 1 : -1;
//     return [...filteredThreats].sort((a, b) => {
//       let r;
//       if (sortKey === '@row') r = a.id - b.id;
//       else if (sortKey === '@score') r = compareValues(a.meta?.score, b.meta?.score);
//       else if (sortKey === '@severity') {
//         r = (SEV_RANK[a.meta?.severity] || 0) - (SEV_RANK[b.meta?.severity] || 0)
//           || compareValues(a.meta?.score, b.meta?.score);
//       } else r = compareValues(a.data[sortKey], b.data[sortKey]);
//       return r * dir;
//     });
//   }, [filteredThreats, sortKey, sortDir]);

//   const pageCount = Math.max(1, Math.ceil(sortedThreats.length / pageSize));
//   const safePage = Math.min(page, pageCount);
//   const pageRows = sortedThreats.slice((safePage - 1) * pageSize, safePage * pageSize);
//   const rangeStart = sortedThreats.length ? (safePage - 1) * pageSize + 1 : 0;
//   const rangeEnd = Math.min(safePage * pageSize, sortedThreats.length);

//   const threatRate = useMemo(() => {
//     if (!result || !result.summary) return 0;
//     const total = Number(result.summary.total_records);
//     const flagged = Number(result.summary.detected_threats);
//     return total > 0 ? Math.min(100, (flagged / total) * 100) : 0;
//   }, [result]);

//   const analytics = useMemo(() => {
//     if (!threats.length) return null;
//     const sev = { high: 0, medium: 0, low: 0 };
//     threats.forEach((t) => {
//       if (t.meta && t.meta.severity in sev) sev[t.meta.severity] += 1;
//     });
//     return {
//       sev,
//       hasSev: sev.high + sev.medium + sev.low > 0,
//       catCols: findCategoricalCols(threats, allCols),
//       timeline: buildTimeline(threats, allCols),
//     };
//   }, [threats, allCols]);

//   const truncated = Boolean(result?.summary?.threats_truncated);
//   const sevTotals = result?.summary?.severity_counts || (analytics ? analytics.sev : null);
//   const catCols = analytics ? analytics.catCols : [];
//   const activeCat =
//     catCol && catCols.includes(catCol)
//       ? catCol
//       : catCols.find((c) => /attack|cat|proto|service|label|port|\bip\b|addr/i.test(c)) || catCols[0] || null;
//   const topList = useMemo(() => (activeCat ? topCounts(threats, activeCat) : []), [threats, activeCat]);

//   /* ----- handlers ----- */
//   const onSort = (key) => {
//     setPage(1);
//     if (key === sortKey) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
//     else {
//       setSortKey(key);
//       setSortDir(key === '@score' || key === '@severity' ? 'desc' : 'asc');
//     }
//   };

//   const toggleCol = (c) =>
//     setVisibleCols((cur) => {
//       const base = cur || defaultCols;
//       return base.includes(c) ? base.filter((x) => x !== c) : [...base, c];
//     });

//   const exportRows = () =>
//     sortedThreats.map(({ id, data, meta }) => ({
//       row: meta?.row || id + 1,
//       ...(meta ? { severity: meta.severity, model_score: meta.score, alert_id: meta.alert_id } : {}),
//       ...data,
//     }));

//   const exportName = () => {
//     const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, '');
//     const run = lastRun || { dataset, model: modelType };
//     return `ai-siem-threats-${run.dataset}-${run.model}-${stamp}`;
//   };

//   const exportCsv = () => {
//     const rows = exportRows();
//     if (!rows.length) return;
//     const cols = Object.keys(rows[0]);
//     const text = [cols.map(csvCell).join(','), ...rows.map((r) => cols.map((c) => csvCell(r[c])).join(','))].join('\n');
//     downloadText(`${exportName()}.csv`, text, 'text/csv;charset=utf-8');
//     notify(`Exported ${num(rows.length)} threats as CSV.`);
//   };

//   const exportJson = () => {
//     const rows = exportRows();
//     if (!rows.length) return;
//     downloadText(`${exportName()}.json`, JSON.stringify(rows, null, 2), 'application/json');
//     notify(`Exported ${num(rows.length)} threats as JSON.`);
//   };

//   // Rebuild the uploaded CSV in the browser and append every row's model output.
//   // The API returns prediction arrays so the backend does not need to echo all benign rows.
//   const exportFullScanCsv = async () => {
//     if (!file || !Array.isArray(result?.all_predictions)) {
//       notify('Run a scan with the selected CSV before exporting the complete result.');
//       return;
//     }
//     try {
//       const parsed = parseCsvDocument(await file.text());
//       if (parsed.length < 2) throw new Error('The selected CSV has no data rows.');
//       const headers = parsed[0];
//       const rows = parsed.slice(1);
//       if (rows.length !== result.all_predictions.length) {
//         throw new Error(`CSV rows (${rows.length}) do not match predictions (${result.all_predictions.length}).`);
//       }
//       const outputHeaders = [...headers, 'predicted_status', 'model_score'];
//       const outputRows = rows.map((row, index) => {
//         const padded = headers.map((_, col) => row[col] ?? '');
//         return [...padded, result.all_predictions[index], result.all_scores?.[index] ?? ''];
//       });
//       const csv = [outputHeaders, ...outputRows].map((row) => row.map(csvCell).join(',')).join('\r\n');
//       downloadText(`${exportName()}-complete.csv`, csv, 'text/csv;charset=utf-8');
//       notify(`Exported all ${num(rows.length)} records with predictions.`);
//     } catch (err) {
//       setError(`Complete export failed: ${err.message}`);
//     }
//   };

//   const handleAlertStatus = async (alertId, status) => {
//     setStatusBusyId(alertId);
//     try {
//       await axios.patch(`${API_URL}/alerts/${alertId}`, { status }, { timeout: 30000 });
//       await refreshAlerts();
//       setSelectedThreat((current) => current && current.meta?.alert_id === alertId
//         ? { ...current, meta: { ...current.meta, status } }
//         : current);
//       notify(`Alert #${alertId} marked ${status}.`);
//     } catch (err) {
//       setError(`Could not update alert status: ${errorMessage(err)}`);
//     } finally {
//       setStatusBusyId(null);
//     }
//   };

//   const handleClearHistory = async () => {
//     try {
//       await axios.delete(`${API_URL}/history`, { timeout: 30000 });
//       await refreshHistory();
//       notify('Persistent scan history cleared.');
//     } catch (err) {
//       setError(`Could not clear history: ${errorMessage(err)}`);
//     }
//   };

//   const handleRowKey = (e, threat) => {
//     if (e.key === 'Enter' || e.key === ' ') {
//       e.preventDefault();
//       setSelectedThreat(threat);
//     }
//   };

//   const busy = loading || comparing;
//   const engineText = {
//     checking: 'Waking up engine...',
//     online: 'API online · models load on demand',
//     offline: 'Backend offline',
//   }[engine];
//   const sortProps = { sortKey, sortDir, onSort };

//   return (
//     <div className="siem">
//       {/* TOAST */}
//       {toast && (
//         <div className="toast" role="status" aria-live="polite">
//           <span className="toast-dot" />
//           <span>
//             <strong>AI-SIEM:</strong> {toast}
//           </span>
//         </div>
//       )}

//       {/* HEADER */}
//       <header className="siem-header">
//         <div className="brand">
//           <svg className="brand-logo" viewBox="0 0 32 32" aria-hidden="true">
//             <path d="M16 3l11 4v8c0 7-4.6 12.3-11 14C9.6 27.3 5 22 5 15V7z" />
//             <path d="M11 16l3.5 3.5L21 12.5" />
//           </svg>
//           <div>
//             <h1 className="brand-title">AI-SIEM</h1>
//             <p className="brand-tagline">
//               AI-driven Security Information and Event Management for intrusion detection
//             </p>
//           </div>
//         </div>
//         <div className={`engine-status ${busy ? 'is-busy' : `is-${engine}`}`}>
//           <span className="engine-dot" />
//           <span>{busy ? 'Analyzing logs' : engineText}</span>
//           {!busy && engine === 'offline' && (
//             <button type="button" className="link-btn" onClick={checkEngine}>Retry</button>
//           )}
//         </div>
//       </header>

//       {API_URL_MISSING && (
//         <div className="alert-warn" role="alert" style={{ margin: '12px 24px' }}>
//           <strong>API URL not set.</strong> This build was made without VITE_API_URL, so it is calling{' '}
//           {API_HOST}. Set VITE_API_URL on the static site and redeploy with a cleared build cache.
//         </div>
//       )}
//       {engine === 'online' && backendOutdated && (
//         <div className="alert-warn" role="alert" style={{ margin: '12px 24px' }}>
//           <strong>Outdated backend.</strong> The server at {API_HOST} is not running the latest code, so scans
//           may fail with errors such as a missing saved_models file. Redeploy the backend service from the
//           latest commit, then reload this page.
//         </div>
//       )}

//       <main className="layout">
//         {/* LEFT: SCAN CONTROLS */}
//         <section className="panel controls" aria-labelledby="controls-title">
//           <div className="panel-head">
//             <h2 className="panel-title" id="controls-title">Scan setup</h2>
//             <span className="tag">v4.0 · M2</span>
//           </div>

//           <form onSubmit={handleScan} className="scan-form">
//             <div>
//               <label className="field-label" htmlFor="dataset">Target dataset</label>
//               <select id="dataset" className="field-input" value={dataset} onChange={(e) => setDataset(e.target.value)}>
//                 {DATASETS.map((d) => (
//                   <option key={d.value} value={d.value}>{d.label}</option>
//                 ))}
//               </select>
//             </div>

//             <div>
//               <label className="field-label" htmlFor="model">Detection model</label>
//               <select id="model" className="field-input" value={modelType} onChange={(e) => setModelType(e.target.value)}>
//                 {MODELS.map((m) => (
//                   <option key={m.value} value={m.value}>{m.label}</option>
//                 ))}
//               </select>
//             </div>

//             <div>
//               <label className="field-label" htmlFor="logs">Security logs (CSV)</label>
//               <div className={`dropzone ${file ? 'has-file' : ''}`}>
//                 <input id="logs" type="file" accept=".csv,text/csv,application/vnd.ms-excel" className="dropzone-input" onChange={handleFile} />
//                 <svg className="dropzone-icon" viewBox="0 0 24 24" aria-hidden="true">
//                   <path d="M12 16V4M7 9l5-5 5 5M4 16v3a1 1 0 001 1h14a1 1 0 001-1v-3" />
//                 </svg>
//                 {file ? (
//                   <>
//                     <span className="dropzone-file">{file.name}</span>
//                     <span className="dropzone-meta">{formatBytes(file.size)}</span>
//                   </>
//                 ) : (
//                   <span>
//                     Drag a CSV log here or <span className="dropzone-link">browse</span>
//                     <span className="dropzone-meta">CSV only, up to {MAX_UPLOAD_MB} MB</span>
//                   </span>
//                 )}
//               </div>
//               {schemaCheck && schemaCheck.dataset === dataset && schemaCheck.missing.length > 0 && (
//                 <div className="alert-warn" role="alert">
//                   <strong>Columns missing.</strong> This file lacks {schemaCheck.missing.length} of the{' '}
//                   {schemaCheck.required} columns the {DATASET_SHORT[dataset]} model needs, such as{' '}
//                   {schemaCheck.missing.slice(0, 3).map((c) => `"${c}"`).join(', ')}. Check the dataset
//                   selection or the file before scanning.
//                 </div>
//               )}
//               {schemaCheck && schemaCheck.dataset === dataset && schemaCheck.missing.length === 0 && (
//                 <p className="field-ok">All {schemaCheck.required} required columns found.</p>
//               )}
//               {(profileLoading || profile) && (
//                 <div className="profile-card">
//                   <div className="card-head">
//                     <h3 className="card-title">Dataset profile</h3>
//                     <span className="tag">Pre-scan check</span>
//                   </div>
//                   {profileLoading && <p className="note">Inspecting CSV structure and feature quality…</p>}
//                   {profile?.error && <p className="profile-error">{profile.error}</p>}
//                   {profile && !profile.error && (
//                     <>
//                       <div className="profile-grid">
//                         <div><span>Records</span><strong>{num(profile.total_records)}</strong></div>
//                         <div><span>Columns</span><strong>{num(profile.total_columns)}</strong></div>
//                         <div><span>Missing cells</span><strong>{num(profile.missing_cells)}</strong></div>
//                         <div><span>Duplicates</span><strong>{num(profile.duplicate_rows)}</strong></div>
//                         <div><span>Numeric</span><strong>{num(profile.numeric_features)}</strong></div>
//                         <div><span>Categorical</span><strong>{num(profile.categorical_features)}</strong></div>
//                       </div>
//                       <p className={profile.schema_valid ? 'field-ok' : 'profile-error'}>
//                         {profile.schema_valid ? 'Dataset schema matches the selected model.' : `Schema mismatch: ${profile.missing_required_columns.length} required columns are missing.`}
//                       </p>
//                       {profile.drift && (
//                         <div className={`drift-card ${profile.drift.changed_feature_count > 0 ? 'drift-card--warning' : ''}`}>
//                           <strong>Batch drift screening</strong>
//                           {!profile.drift.has_baseline ? (
//                             <p>No previous successful scan exists for this dataset yet. The first scan creates the baseline.</p>
//                           ) : (
//                             <>
//                               <p>{profile.drift.message} {num(profile.drift.changed_feature_count)} of {num(profile.drift.features_checked)} numeric features crossed the screening threshold.</p>
//                               {profile.drift.changed_features?.length > 0 && (
//                                 <div className="chips">{profile.drift.changed_features.slice(0, 5).map((item) => <span className="chip" key={item.feature}>{item.feature}: {item.mean_shift_in_baseline_std}σ</span>)}</div>
//                               )}
//                               <small>Heuristic comparison with the last successful scan; not proof of an attack or model degradation.</small>
//                             </>
//                           )}
//                         </div>
//                       )}
//                       {profile.preview_rows?.length > 0 && (
//                         <details className="preview-details">
//                           <summary>Preview first {profile.preview_rows.length} rows</summary>
//                           <div className="table-wrap preview-wrap">
//                             <table className="data-table">
//                               <thead><tr>{profile.preview_columns.map((col) => <th key={col}>{col}</th>)}</tr></thead>
//                               <tbody>{profile.preview_rows.map((row, index) => (
//                                 <tr key={index}>{profile.preview_columns.map((col) => <td key={col}>{row[col] == null ? '—' : String(row[col])}</td>)}</tr>
//                               ))}</tbody>
//                             </table>
//                           </div>
//                         </details>
//                       )}
//                     </>
//                   )}
//                 </div>
//               )}
//             </div>

//             <button type="submit" disabled={loading || (schemaCheck?.dataset === dataset && schemaCheck.missing.length > 0)} className="scan-btn">
//               {loading && <span className="spinner" aria-hidden="true" />}
//               {loading ? 'Analyzing logs...' : 'Run threat scan'}
//             </button>
//           </form>

//           {loading && (
//             <div className="progress" aria-live="polite">
//               <div className="progress-track">
//                 <span className="progress-fill is-indeterminate" />
//               </div>
//               <div className="progress-label">
//                 <span>Uploading CSV and analyzing logs…</span>
//               </div>
//             </div>
//           )}

//           {error && (
//             <div className="alert-error" role="alert">
//               <strong>Error:</strong> {error}
//             </div>
//           )}

//           <div className="panel-foot">
//             <span>Endpoint</span>
//             <span>{API_HOST}</span>
//           </div>
//         </section>

//         {/* RIGHT: SUMMARY + TABS */}
//         <div className="results">
//           {result && (
//             <>
//               <div className="stats">
//                 <div className="stat">
//                   <div>
//                     <p className="stat-label">Total flow records</p>
//                     <p className="stat-value">{num(result.summary.total_records)}</p>
//                   </div>
//                 </div>
//                 <div className="stat stat--green">
//                   <div>
//                     <p className="stat-label">Normal traffic</p>
//                     <p className="stat-value">{num(result.summary.normal_traffic)}</p>
//                   </div>
//                 </div>
//                 <div className="stat stat--magenta">
//                   <div>
//                     <p className="stat-label">Threats flagged</p>
//                     <p className="stat-value">{num(result.summary.detected_threats)}</p>
//                   </div>
//                   <div
//                     className="ring"
//                     style={{ '--pct': threatRate }}
//                     role="img"
//                     aria-label={`${threatRate.toFixed(1)} percent of records flagged`}
//                   >
//                     <span className="ring-text">{threatRate.toFixed(1)}%</span>
//                   </div>
//                 </div>
//                 {result.summary.elapsed_seconds != null && (
//                   <div className="stat stat--amber">
//                     <div>
//                       <p className="stat-label">Scan time</p>
//                       <p className="stat-value">{result.summary.elapsed_seconds}s</p>
//                     </div>
//                   </div>
//                 )}
//               </div>
//               {lastRun && (
//                 <div className="run-info">
//                   <span className="tag">{DATASET_SHORT[lastRun.dataset]}</span>
//                   <span className="tag">{MODEL_SHORT[lastRun.model]}</span>
//                   <span className="tag">{lastRun.fileName}</span>
//                   {lastRun.scanId && <span className="tag">Scan #{lastRun.scanId}</span>}
//                   <button type="button" className="btn-ghost btn-ghost--accent" onClick={exportFullScanCsv}>Export full scan CSV</button>
//                 </div>
//               )}
//             </>
//           )}

//           <div className="pipeline-strip" aria-label="Detection workflow">
//             <span>CSV ingestion</span><i>›</i><span>Validation &amp; cleaning</span><i>›</i>
//             <span>Event encoding / TF-IDF</span><i>›</i><span>Basepoint similarity</span><i>›</i>
//             <span>ANN + ML</span><i>›</i><span>SIEM alerts</span>
//           </div>
//           <section className={`panel feed ${loading ? 'is-scanning' : ''}`}>
//             <div className="tabs" role="tablist" aria-label="Dashboard views">
//               {TABS.map(([key, label]) => (
//                 <button
//                   key={key}
//                   type="button"
//                   role="tab"
//                   id={`tab-${key}`}
//                   aria-selected={tab === key}
//                   aria-controls={`panel-${key}`}
//                   className="tab"
//                   onClick={() => setTab(key)}
//                 >
//                   {label}
//                 </button>
//               ))}
//             </div>

//             {/* ---------- THREAT FEED ---------- */}
//             {tab === 'feed' && (
//               <div role="tabpanel" id="panel-feed" aria-labelledby="tab-feed">
//                 {!result ? (
//                   <div className="empty">
//                     <strong>{loading ? 'Analyzing your logs...' : 'No scan yet'}</strong>
//                     <span>
//                       {loading
//                         ? 'Detected threats will appear here as soon as the scan finishes.'
//                         : 'Choose a dataset and model, upload a CSV log, then run the threat scan.'}
//                     </span>
//                   </div>
//                 ) : threats.length === 0 ? (
//                   <div className="empty empty--safe">
//                     <strong>No threats detected</strong>
//                     <span>Zero malicious anomalies were found in this batch.</span>
//                   </div>
//                 ) : (
//                   <>
//                     {truncated && (
//                       <div className="banner" role="note">
//                         Showing the {num(result.summary.threats_returned)} highest-scoring threats out of{' '}
//                         {num(result.summary.detected_threats)}. Threat-only exports use the returned rows;
//                         the full scan export includes every row with its prediction.
//                       </div>
//                     )}
//                     <div className="toolbar">
//                       <div className="toolbar-actions">
//                         <span className="tag tag-hot">{num(sortedThreats.length)} flagged</span>
//                         <input
//                           type="text"
//                           className="search-input"
//                           placeholder="Filter threats..."
//                           aria-label="Filter threats"
//                           value={searchTerm}
//                           onChange={(e) => {
//                             setSearchTerm(e.target.value);
//                             setPage(1);
//                           }}
//                         />
//                         {hasMeta && analytics && (
//                           <div className="seg-group" role="group" aria-label="Filter by severity">
//                             {['all', 'high', 'medium', 'low'].map((level) => (
//                               <button
//                                 key={level}
//                                 type="button"
//                                 className={`seg seg--${level} ${sevFilter === level ? 'is-active' : ''}`}
//                                 aria-pressed={sevFilter === level}
//                                 onClick={() => {
//                                   setSevFilter(level);
//                                   setPage(1);
//                                 }}
//                               >
//                                 {level === 'all' ? 'All' : level}
//                                 <span className="seg-count">
//                                   {level === 'all' ? num(threats.length) : num(analytics.sev[level])}
//                                 </span>
//                               </button>
//                             ))}
//                           </div>
//                         )}
//                       </div>
//                       <div className="toolbar-actions">
//                         <div className="menu-wrap">
//                           <button
//                             type="button"
//                             className="btn-ghost"
//                             aria-expanded={showColMenu}
//                             onClick={() => setShowColMenu((s) => !s)}
//                           >
//                             Columns ({shownCols.length})
//                           </button>
//                           {showColMenu && (
//                             <>
//                               <div className="menu-scrim" onClick={() => setShowColMenu(false)} />
//                               <div className="menu" role="group" aria-label="Choose columns">
//                                 {allCols.map((c) => (
//                                   <label key={c} className="menu-item">
//                                     <input type="checkbox" checked={shownCols.includes(c)} onChange={() => toggleCol(c)} />
//                                     <span>{c}</span>
//                                   </label>
//                                 ))}
//                               </div>
//                             </>
//                           )}
//                         </div>
//                         <button type="button" className="btn-ghost" onClick={exportCsv}>Export CSV</button>
//                         <button type="button" className="btn-ghost" onClick={exportJson}>Export threats JSON</button>
//                       </div>
//                     </div>

//                     {sortedThreats.length === 0 ? (
//                       <div className="empty">
//                         <strong>No matches</strong>
//                         <span>No threats match your filter. Try a different keyword.</span>
//                       </div>
//                     ) : (
//                       <>
//                         <div className="feed-scroll">
//                           <table className="threat-table">
//                             <thead>
//                               <tr>
//                                 <SortHeader k="@row" label="Row" {...sortProps} />
//                                 {hasMeta ? <SortHeader k="@severity" label="Severity" {...sortProps} /> : <th>Status</th>}
//                                 {hasMeta && <SortHeader k="@score" label="Score" {...sortProps} />}
//                                 {shownCols.map((c) => (
//                                   <SortHeader key={c} k={c} label={c} {...sortProps} />
//                                 ))}
//                                 <th className="col-action">Action</th>
//                               </tr>
//                             </thead>
//                             <tbody>
//                               {pageRows.map((t) => (
//                                 <tr
//                                   key={t.id}
//                                   className="threat-row"
//                                   tabIndex={0}
//                                   onClick={() => setSelectedThreat(t)}
//                                   onKeyDown={(e) => handleRowKey(e, t)}
//                                 >
//                                   <td className="col-index">#{t.meta?.row ?? (t.id + 1)}</td>
//                                   <td><SeverityBadge severity={t.meta?.severity} /></td>
//                                   {hasMeta && (
//                                     <td className="col-score">
//                                       <span className="score">
//                                         <span className="score-bar"><i style={{ width: `${Math.round(t.meta.score * 100)}%` }} /></span>
//                                         {t.meta.score.toFixed(3)}
//                                       </span>
//                                     </td>
//                                   )}
//                                   {shownCols.map((c) => (
//                                     <td key={c} className="col-attr" data-label={c} title={`${c}: ${t.data[c]}`}>
//                                       {t.data[c] === null ? 'null' : String(t.data[c])}
//                                     </td>
//                                   ))}
//                                   <td className="col-action">
//                                     <button
//                                       type="button"
//                                       className="btn-ghost"
//                                       onClick={(e) => {
//                                         e.stopPropagation();
//                                         setSelectedThreat(t);
//                                       }}
//                                     >
//                                       Inspect
//                                     </button>
//                                   </td>
//                                 </tr>
//                               ))}
//                             </tbody>
//                           </table>
//                         </div>

//                         <div className="pager">
//                           <span>
//                             {num(rangeStart)}-{num(rangeEnd)} of {num(sortedThreats.length)}
//                           </span>
//                           <div className="pager-controls">
//                             <label htmlFor="page-size">Rows per page</label>
//                             <select
//                               id="page-size"
//                               className="field-input select-sm"
//                               value={pageSize}
//                               onChange={(e) => {
//                                 setPageSize(Number(e.target.value));
//                                 setPage(1);
//                               }}
//                             >
//                               {PAGE_SIZES.map((s) => (
//                                 <option key={s} value={s}>{s}</option>
//                               ))}
//                             </select>
//                             <button type="button" className="btn-ghost" disabled={safePage <= 1} onClick={() => setPage(safePage - 1)}>
//                               Previous
//                             </button>
//                             <span>Page {safePage} of {pageCount}</span>
//                             <button type="button" className="btn-ghost" disabled={safePage >= pageCount} onClick={() => setPage(safePage + 1)}>
//                               Next
//                             </button>
//                           </div>
//                         </div>
//                       </>
//                     )}
//                   </>
//                 )}
//               </div>
//             )}

//             {/* ---------- ANALYTICS ---------- */}
//             {tab === 'analytics' && (
//               <div role="tabpanel" id="panel-analytics" aria-labelledby="tab-analytics">
//                 {!result ? (
//                   <div className="empty">
//                     <strong>No data to chart</strong>
//                     <span>Run a threat scan to see charts and evaluation metrics.</span>
//                   </div>
//                 ) : (
//                   <div className="analytics">
//                     {truncated && (
//                       <div className="banner card--wide" role="note">
//                         Severity totals and the donut cover all {num(result.summary.detected_threats)} threats.
//                         The value and time charts use the {num(result.summary.threats_returned)} highest-scoring ones.
//                       </div>
//                     )}
//                     <div className="card">
//                       <h3 className="card-title">Normal vs threat traffic</h3>
//                       <div className="donut-wrap">
//                         <div className="donut" style={{ '--p': threatRate }} role="img" aria-label={`${threatRate.toFixed(1)} percent flagged`}>
//                           <div className="donut-center">
//                             <strong>{threatRate.toFixed(1)}%</strong>
//                             <span>flagged</span>
//                           </div>
//                         </div>
//                         <ul className="legend">
//                           <li><i className="dot dot--threat" />Threats: {num(result.summary.detected_threats)}</li>
//                           <li><i className="dot dot--normal" />Normal: {num(result.summary.normal_traffic)}</li>
//                         </ul>
//                       </div>
//                     </div>

//                     {analytics && analytics.hasSev && sevTotals && (
//                       <div className="card">
//                         <h3 className="card-title">Threats by severity</h3>
//                         <BarList
//                           items={[
//                             { label: 'High', value: sevTotals.high, color: 'var(--red)' },
//                             { label: 'Medium', value: sevTotals.medium, color: 'var(--amber)' },
//                             { label: 'Low', value: sevTotals.low, color: 'var(--cyan)' },
//                           ]}
//                         />
//                       </div>
//                     )}

//                     {catCols.length > 0 && (
//                       <div className="card">
//                         <div className="card-head">
//                           <h3 className="card-title">Most common values</h3>
//                           <select
//                             className="field-input select-sm"
//                             aria-label="Column to summarize"
//                             value={activeCat || ''}
//                             onChange={(e) => setCatCol(e.target.value)}
//                           >
//                             {catCols.map((c) => (
//                               <option key={c} value={c}>{c}</option>
//                             ))}
//                           </select>
//                         </div>
//                         <BarList items={topList} />
//                       </div>
//                     )}

//                     {analytics && analytics.timeline && (
//                       <div className="card card--wide">
//                         <h3 className="card-title">Threats over time ({analytics.timeline.col})</h3>
//                         <div className="timeline" role="img" aria-label="Threat count over time">
//                           {analytics.timeline.counts.map((c, i) => (
//                             <span
//                               key={i}
//                               title={`${c} threats`}
//                               style={{ height: `${(c / Math.max(1, ...analytics.timeline.counts)) * 100}%` }}
//                             />
//                           ))}
//                         </div>
//                         <div className="timeline-axis">
//                           <span>{new Date(analytics.timeline.min).toLocaleString()}</span>
//                           <span>{new Date(analytics.timeline.max).toLocaleString()}</span>
//                         </div>
//                       </div>
//                     )}

//                     <div className="card card--wide">
//                       <h3 className="card-title">Evaluation metrics (labelled CSV only)</h3>
//                       {result.metrics ? (
//                         <MetricsPanel metrics={result.metrics} />
//                       ) : (
//                         <p className="note">
//                           Include a ground-truth label/class column in the test CSV to calculate accuracy, precision, recall, F1, FPR and the confusion matrix.
//                         </p>
//                       )}
//                     </div>
//                   </div>
//                 )}
//               </div>
//             )}

//             {/* ---------- MODEL COMPARISON ---------- */}
//             {tab === 'compare' && (
//               <div role="tabpanel" id="panel-compare" aria-labelledby="tab-compare">
//                 <div className="toolbar">
//                   <p className="note note--flush">
//                     Runs your uploaded CSV through all eight models on {DATASET_SHORT[dataset]}.
//                     Large files can take a few minutes.
//                   </p>
//                   <button type="button" className="scan-btn scan-btn--inline" disabled={comparing || loading} onClick={handleCompare}>
//                     {comparing && <span className="spinner" aria-hidden="true" />}
//                     {comparing ? 'Comparing models...' : 'Compare all models'}
//                   </button>
//                 </div>
//                 {compareError && (
//                   <div className="alert-error" role="alert">
//                     <strong>Error:</strong> {compareError}
//                   </div>
//                 )}
//                 {compareResult ? (
//                   <CompareTable data={compareResult} />
//                 ) : (
//                   !compareError && (
//                     <div className="empty">
//                       <strong>{comparing ? 'Running every model...' : 'No comparison yet'}</strong>
//                       <span>
//                         {comparing
//                           ? 'Results appear here when all models have finished.'
//                           : 'Upload a CSV, choose a dataset, then compare all models to see where they agree.'}
//                       </span>
//                     </div>
//                   )
//                 )}
//               </div>
//             )}

//             {/* ---------- ARCHITECTURE MAPPING AND PROJECT CONTRIBUTIONS ---------- */}
//             {tab === 'architecture' && (
//               <div role="tabpanel" id="panel-architecture" aria-labelledby="tab-architecture" className="architecture-view">
//                 <div className="architecture-heading">
//                   <span className="tag">FINAL IMPLEMENTED ARCHITECTURE</span>
//                   <h2>AI-SIEM processing pipeline</h2>
//                   <p className="note">This view maps the running application to the base research workflow and separates the new implementation contributions.</p>
//                 </div>
//                 <div className="architecture-flow">
//                   <article className="architecture-stage">
//                     <span className="stage-number">01</span><h3>Data ingestion</h3>
//                     <p>CSV upload · dataset selection · header/schema validation · dataset preview</p>
//                     <span className="stage-output">Output: validated flow records</span>
//                   </article>
//                   <div className="architecture-arrow">↓</div>
//                   <article className="architecture-stage">
//                     <span className="stage-number">02</span><h3>Event preprocessing &amp; profiling</h3>
//                     <p>Missing/infinite value cleaning → fitted EventEncoder → stored TF-IDF vectorizer → cosine similarity with stored basepoint → scaler and clipping</p>
//                     <span className="stage-output">Output: model-compatible event-profile feature vector</span>
//                   </article>
//                   <div className="architecture-arrow">↓</div>
//                   <article className="architecture-stage architecture-stage--models">
//                     <span className="stage-number">03</span><h3>AI learning / inference engine</h3>
//                     <div className="architecture-models">
//                       <span>FCNN</span><span>1D-CNN</span><span>LSTM</span><span>Random Forest</span><span>Decision Tree</span><span>SVM</span><span>KNN</span><span>Naive Bayes</span>
//                     </div>
//                     <span className="stage-output">Output: class prediction + model score</span>
//                   </article>
//                   <div className="architecture-arrow">↓</div>
//                   <article className="architecture-stage">
//                     <span className="stage-number">04</span><h3>Detection &amp; evaluation</h3>
//                     <p>Normal/Attack result · severity band · confusion matrix · Accuracy · Precision · Recall/TPR · FPR · Specificity · F1 · MCC · ROC-AUC / PR-AUC (when valid)</p>
//                     <span className="stage-output">Output: detection result and measurable evaluation</span>
//                   </article>
//                   <div className="architecture-arrow">↓</div>
//                   <article className="architecture-stage architecture-stage--enhanced">
//                     <span className="stage-number">05</span><h3>Enhanced SIEM operations</h3>
//                     <p>Multi-model consensus · disagreement review · source/destination alert correlation · batch drift screening · persistent SQLite alert queue · status updates · scan history · complete CSV export</p>
//                     <span className="stage-output">Output: analyst-ready threat monitoring</span>
//                   </article>
//                 </div>

//                 <div className="architecture-section">
//                   <h3 className="card-title">Mapping to the base research paper</h3>
//                   <div className="table-wrap">
//                     <table className="data-table">
//                       <thead><tr><th>Research paper phase</th><th>Corresponding project module</th><th>Implementation detail</th></tr></thead>
//                       <tbody>
//                         <tr><td>Collected security events</td><td>CSV ingestion</td><td>Dataset selection, upload, inspection and schema validation</td></tr>
//                         <tr><td>Data parsing / preprocessing</td><td>EventEncoder + cleaning</td><td>Fitted numerical bins, categorical tokens and missing-value handling</td></tr>
//                         <tr><td>TF-IDF normalization</td><td>Stored vectorizer</td><td>Transforms event-token documents using the fitted vectorizer</td></tr>
//                         <tr><td>Event profile / basepoints</td><td>Cosine similarity + scaler</td><td>Compares each vector to stored reference basepoints and prepares model features</td></tr>
//                         <tr><td>ANN learning engine</td><td>FCNN / CNN / LSTM</td><td>Loads saved Keras models for inference</td></tr>
//                         <tr><td>Conventional ML evaluation</td><td>RF / DT / SVM / KNN / NB</td><td>Runs the stored classifiers on the same prepared feature matrix</td></tr>
//                         <tr><td>Real-time threat detection / dashboard</td><td>CSV scan + React SIEM</td><td>Batch-based CSV inference, alerts, analytics and investigation</td></tr>
//                       </tbody>
//                     </table>
//                   </div>
//                   <div className="architecture-caveat">
//                     <strong>Research fidelity note:</strong> The supplied model artifacts use a fitted row-wise event encoder, TF-IDF vectorizer, basepoint similarity and scaler. The paper also describes grouping concurrent events by source/destination using sliding time windows before TF-IDF. That sliding-window aggregation is not inserted into this inference path because it would change the saved models' input distribution and shape. A strict reproduction would require rebuilding the training data and retraining all affected models with the windowed profiles.
//                   </div>
//                 </div>

//                 <div className="architecture-section">
//                   <h3 className="card-title">Our contribution / improvement over the base paper</h3>
//                   <p className="note">The base paper already proposes FCNN, CNN, LSTM and compares conventional ML classifiers. We therefore present the following system-level extensions as our contributions, not the existence of multiple models itself.</p>
//                   <div className="contribution-grid">
//                     <article className="contribution-card"><span>CONTRIBUTION 01</span><h4>Consensus &amp; disagreement analysis</h4><p>Combines predictions from all models that ran successfully, reports majority decisions, identifies tied votes and exposes non-unanimous records for analyst review.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 02</span><h4>False-alarm-aware evaluation</h4><p>Extends evaluation with FPR, TPR, specificity, balanced accuracy, MCC, ROC-AUC and PR-AUC when ground-truth labels and usable scores are present.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 03</span><h4>Persistent alert investigation</h4><p>Stores scan summaries and threat alerts in SQLite and supports New, Reviewed and Resolved workflows across page refreshes.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 04</span><h4>Dataset transparency &amp; export</h4><p>Profiles incoming CSV files before scanning, previews records and exports the complete input dataset with each row's prediction and model score.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 05</span><h4>Cross-record alert correlation</h4><p>Enriches suspicious rows with counts of other alerts sharing source or destination addresses when those columns exist.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 06</span><h4>Batch feature-drift screening</h4><p>Compares numeric feature means with the last successful scan for the same dataset and flags potential distribution shifts for review.</p></article>
//                   </div>
//                 </div>
//               </div>
//             )}

//             {/* ---------- PERSISTENT ALERT QUEUE ---------- */}
//             {tab === 'alerts' && (
//               <div role="tabpanel" id="panel-alerts" aria-labelledby="tab-alerts">
//                 <div className="toolbar alert-toolbar">
//                   <div>
//                     <h3 className="card-title">Persistent alert queue</h3>
//                     <p className="note note--flush">Alerts are stored by the backend in SQLite and remain after a browser refresh.</p>
//                   </div>
//                   <div className="toolbar-actions">
//                     <select className="field-input select-sm" value={alertStatusFilter} onChange={(event) => setAlertStatusFilter(event.target.value)} aria-label="Filter alert status">
//                       <option value="all">All statuses</option><option value="new">New</option><option value="reviewed">Reviewed</option><option value="resolved">Resolved</option>
//                     </select>
//                     <button type="button" className="btn-ghost" onClick={refreshAlerts} disabled={alertsLoading}>{alertsLoading ? 'Refreshing…' : 'Refresh alerts'}</button>
//                   </div>
//                 </div>
//                 <AlertsTable
//                   alerts={alerts.filter((alert) => alertStatusFilter === 'all' || alert.status === alertStatusFilter)}
//                   onStatusChange={handleAlertStatus}
//                   statusBusyId={statusBusyId}
//                   onInspect={(alert) => setSelectedThreat({
//                     id: alert.row_number - 1,
//                     data: alert.record,
//                     meta: {
//                       ...alert.meta,
//                       alert_id: alert.id,
//                       status: alert.status,
//                       row: alert.row_number,
//                       score: alert.model_score,
//                       severity: alert.severity,
//                       similarity_to_normal: alert.similarity_to_normal,
//                       similarity_to_reference: alert.similarity_to_normal,
//                     },
//                   })}
//                 />
//               </div>
//             )}

//             {/* ---------- PERSISTENT HISTORY ---------- */}
//             {tab === 'history' && (
//               <div role="tabpanel" id="panel-history" aria-labelledby="tab-history">
//                 {history.length === 0 ? (
//                   <div className="empty">
//                     <strong>No scans yet</strong>
//                     <span>Completed scans are stored in the backend database and remain available after refresh.</span>
//                   </div>
//                 ) : (
//                   <>
//                     <div className="toolbar">
//                       <p className="note note--flush">Persistent scan summaries. Detailed CSV records remain on your device unless exported.</p>
//                       <button type="button" className="btn-ghost" onClick={handleClearHistory}>Clear history &amp; alerts</button>
//                     </div>
//                     <HistoryTable history={history} />
//                   </>
//                 )}
//               </div>
//             )}
//           </section>
//         </div>
//       </main>

//       {/* INSPECT MODAL */}
//       {selectedThreat && (
//         <div className="modal-backdrop" onClick={() => setSelectedThreat(null)}>
//           <div
//             className="modal"
//             role="dialog"
//             aria-modal="true"
//             aria-labelledby="inspector-title"
//             onClick={(e) => e.stopPropagation()}
//           >
//             <div className="modal-head">
//               <h3 className="panel-title" id="inspector-title">Network flow inspector</h3>
//               <button type="button" className="modal-close" aria-label="Close inspector" onClick={() => setSelectedThreat(null)}>
//                 &times;
//               </button>
//             </div>

//             <div className="modal-body">
//               {selectedThreat.meta && (
//                 <>
//                   <div className="inspect-summary">
//                     <SeverityBadge severity={selectedThreat.meta.severity} />
//                     <span>Model score <strong>{selectedThreat.meta.score.toFixed(3)}</strong></span>
//                     <span>Similarity to reference profile <strong>{(selectedThreat.meta.similarity_to_reference ?? selectedThreat.meta.similarity_to_normal).toFixed(3)}</strong></span>
//                     <span>CSV row <strong>{num(selectedThreat.meta.row)}</strong></span>
//                     {selectedThreat.meta.alert_id && <span>Alert ID <strong>#{selectedThreat.meta.alert_id}</strong></span>}
//                     {selectedThreat.meta.status && <span>Status <strong>{selectedThreat.meta.status}</strong></span>}
//                   </div>
//                   {(selectedThreat.meta.source_ip || selectedThreat.meta.destination_ip) && (
//                     <div className="inspect-correlation">
//                       <h4>Related traffic context</h4>
//                       <p>Source: <strong>{selectedThreat.meta.source_ip || 'Not present'}</strong> · Destination: <strong>{selectedThreat.meta.destination_ip || 'Not present'}</strong></p>
//                       <p>Threat records sharing source: <strong>{num(selectedThreat.meta.related_source_alerts || 0)}</strong> · sharing destination: <strong>{num(selectedThreat.meta.related_destination_alerts || 0)}</strong></p>
//                       <p className="note">This is post-detection correlation across the uploaded CSV, not proof that the IP is malicious.</p>
//                     </div>
//                   )}
//                   {selectedThreat.meta.unusual_events.length > 0 && (
//                     <div className="inspect-events">
//                       <h4>Most unusual events compared with normal traffic</h4>
//                       <div className="chips">
//                         {selectedThreat.meta.unusual_events.map((ev) => (
//                           <span className="chip" key={ev}>
//                             <span className="chip-val">{ev}</span>
//                           </span>
//                         ))}
//                       </div>
//                       <p>
//                         These vectorized event features are greater than the stored reference basepoint.
//                         They describe differences from the reference profile, not the model&apos;s internal reasoning.
//                       </p>
//                     </div>
//                   )}
//                 </>
//               )}
//               {Object.entries(selectedThreat.data).map(([key, val]) => (
//                 <div key={key} className="kv-row">
//                   <span className="kv-key">{key}</span>
//                   <span className="kv-val">{val !== null ? String(val) : 'null'}</span>
//                 </div>
//               ))}
//             </div>

//             <div className="modal-foot modal-foot--actions">
//               {selectedThreat.meta?.alert_id && (
//                 <>
//                   <button type="button" className="btn-ghost" disabled={statusBusyId === selectedThreat.meta.alert_id} onClick={() => handleAlertStatus(selectedThreat.meta.alert_id, 'reviewed')}>Mark reviewed</button>
//                   <button type="button" className="btn-ghost" disabled={statusBusyId === selectedThreat.meta.alert_id} onClick={() => handleAlertStatus(selectedThreat.meta.alert_id, 'resolved')}>Resolve alert</button>
//                 </>
//               )}
//               <button type="button" className="scan-btn" onClick={() => setSelectedThreat(null)}>Close inspector</button>
//             </div>
//           </div>
//         </div>
//       )}
//     </div>
//   );
// }


// ////OLD LAYOUT
// import React, { useState, useMemo, useEffect, useCallback } from 'react';
// import { createPortal } from 'react-dom';
// import axios from 'axios';
// import './App1.css';

// // Always use the local FastAPI backend during `npm run dev`.
// // In a production build, use VITE_API_URL; otherwise fall back to the deployed API.
// const API_URL = (
//   import.meta.env.DEV
//     ? 'http://127.0.0.1:8000'
//     : (import.meta.env.VITE_API_URL || 'https://cybersecurity-ann-api.onrender.com')
// ).trim().replace(/\/+$/, '');

// // Visible in the browser console so you can confirm the exact target being called.
// console.info('[AI-SIEM] API base URL:', API_URL);

// const API_HOST = API_URL.replace(/^https?:\/\//, '');
// const API_URL_MISSING = import.meta.env.PROD && !/^https:\/\//i.test(API_URL);
// const MAX_UPLOAD_MB = Number(import.meta.env.VITE_MAX_UPLOAD_MB || 30);
// const PAGE_SIZES = [10, 25, 50, 100];
// const SEV_RANK = { high: 3, medium: 2, low: 1 };

// const DATASETS = [
//   { value: 'cicids2017', label: 'CICIDS2017 (Network Flows)' },
//   { value: 'nsl_kdd', label: 'NSL-KDD (Signatures)' },
//   { value: 'unsw_nb15', label: 'UNSW-NB15 (Modern Threats)' },
// ];

// const MODELS = [
//   { value: 'fcnn', label: 'FCNN (Deep Neural Net)' },
//   { value: 'cnn', label: '1D-CNN (Spatial Extraction)' },
//   { value: 'lstm', label: 'LSTM (Temporal Sequence)' },
//   { value: 'random_forest', label: 'Random Forest' },
//   { value: 'decision_tree', label: 'Decision Tree' },
//   { value: 'svm', label: 'Support Vector Machine' },
//   { value: 'knn', label: 'K-Nearest Neighbors' },
//   { value: 'naive_bayes', label: 'Naive Bayes' },
// ];

// const DATASET_SHORT = { cicids2017: 'CICIDS2017', nsl_kdd: 'NSL-KDD', unsw_nb15: 'UNSW-NB15' };
// const MODEL_SHORT = {
//   fcnn: 'FCNN', cnn: '1D-CNN', lstm: 'LSTM', random_forest: 'Random Forest',
//   decision_tree: 'Decision Tree', svm: 'SVM', knn: 'KNN', naive_bayes: 'Naive Bayes',
// };
// const TABS = [
//   ['feed', 'Threat feed'],
//   ['analytics', 'Analytics'],
//   ['compare', 'Model comparison'],
//   ['architecture', 'Architecture & contributions'],
//   ['alerts', 'Alert queue'],
//   ['history', 'Scan history'],
// ];

// /* ---------- helpers ---------- */
// const num = (n) => Number(n ?? 0).toLocaleString();

// const formatBytes = (b) =>
//   b < 1024 * 1024 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1024 / 1024).toFixed(1)} MB`;

// const isNil = (v) => v === null || v === undefined || v === '';

// function compareValues(a, b) {
//   if (isNil(a) || isNil(b)) return isNil(a) === isNil(b) ? 0 : isNil(a) ? -1 : 1;
//   const x = Number(a);
//   const y = Number(b);
//   if (!Number.isNaN(x) && !Number.isNaN(y)) return x - y;
//   return String(a).localeCompare(String(b));
// }

// function csvCell(v) {
//   if (v === null || v === undefined) return '';
//   let s = String(v);
//   // Log text can be attacker-controlled: stop spreadsheets from running it as a formula
//   if (typeof v === 'string' && /^[=+\-@]/.test(v) && Number.isNaN(Number(v))) s = `'${s}`;
//   return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
// }

// function downloadText(filename, text, mime) {
//   const url = URL.createObjectURL(new Blob([text], { type: mime }));
//   const a = document.createElement('a');
//   a.href = url;
//   a.download = filename;
//   document.body.appendChild(a);
//   a.click();
//   a.remove();
//   URL.revokeObjectURL(url);
// }

// function toTimestamp(v) {
//   if (isNil(v)) return NaN;
//   if (typeof v === 'number') return v >= 1e11 ? v : v >= 1e9 ? v * 1000 : NaN; // epoch ms / s
//   return Date.parse(String(v));
// }

// function buildTimeline(threats, cols, bins = 24) {
//   for (const col of cols.filter((c) => /time|date|stamp/i.test(c))) {
//     const stamps = [];
//     for (const t of threats) {
//       const ts = toTimestamp(t.data[col]);
//       if (!Number.isNaN(ts)) stamps.push(ts);
//     }
//     if (stamps.length < 2 || stamps.length < threats.length * 0.8) continue;
//     let min = Infinity;
//     let max = -Infinity;
//     for (const ts of stamps) {
//       if (ts < min) min = ts;
//       if (ts > max) max = ts;
//     }
//     if (min === max) continue;
//     const counts = new Array(bins).fill(0);
//     for (const ts of stamps) {
//       counts[Math.min(bins - 1, Math.floor(((ts - min) / (max - min)) * bins))] += 1;
//     }
//     return { col, min, max, counts };
//   }
//   return null;
// }

// function findCategoricalCols(threats, cols) {
//   const sample = threats.slice(0, 5000);
//   return cols.filter((c) => {
//     if (c === 'predicted_status') return false;
//     const seen = new Set();
//     for (const t of sample) seen.add(String(t.data[c]));
//     if (sample.length > 1 && seen.size < 2) return false; // a constant column says nothing
//     if (sample.length >= 3 && seen.size === sample.length) return false; // looks like an ID
//     return seen.size <= 25 || seen.size <= sample.length * 0.5; // includes repeated ports and IPs
//   });
// }

// function parseCsvLine(line) {
//   const out = [];
//   let cur = '';
//   let quoted = false;
//   for (let i = 0; i < line.length; i += 1) {
//     const ch = line[i];
//     if (quoted) {
//       if (ch === '"') {
//         if (line[i + 1] === '"') {
//           cur += '"';
//           i += 1;
//         } else quoted = false;
//       } else cur += ch;
//     } else if (ch === '"') quoted = true;
//     else if (ch === ',') {
//       out.push(cur);
//       cur = '';
//     } else cur += ch;
//   }
//   out.push(cur);
//   return out;
// }

// // Parse a full CSV document, including commas/newlines inside quoted cells.
// // This is used only when the user explicitly exports the complete scan result.
// function parseCsvDocument(text) {
//   const rows = [];
//   let row = [];
//   let field = '';
//   let quoted = false;
//   const source = String(text).replace(/^\uFEFF/, '');
//   for (let i = 0; i < source.length; i += 1) {
//     const ch = source[i];
//     if (quoted) {
//       if (ch === '"' && source[i + 1] === '"') {
//         field += '"';
//         i += 1;
//       } else if (ch === '"') quoted = false;
//       else field += ch;
//     } else if (ch === '"') quoted = true;
//     else if (ch === ',') {
//       row.push(field);
//       field = '';
//     } else if (ch === '\n') {
//       row.push(field.replace(/\r$/, ''));
//       if (row.some((value) => value !== '')) rows.push(row);
//       row = [];
//       field = '';
//     } else field += ch;
//   }
//   row.push(field.replace(/\r$/, ''));
//   if (row.some((value) => value !== '')) rows.push(row);
//   return rows;
// }

// async function readCsvHeader(file) {
//   const text = await file.slice(0, 256 * 1024).text();
//   return parseCsvLine(text.replace(/^\uFEFF/, '').split(/\r?\n/)[0]).map((c) => c.trim());
// }

// function errorMessage(err) {
//   const detail = err.response?.data?.detail;
//   if (typeof detail === 'string') return detail;
//   if (err.response?.status === 413) return 'The file is too large for the server.';
//   if (err.response) return 'The server rejected this request. Check the dataset, model and CSV file.';
//   if (err.code === 'ECONNABORTED') return 'The request timed out. The server may be starting up, so try again in a minute.';
//   return `Could not reach the backend at ${API_HOST}. If it is on a free plan it may still be waking up, so wait a minute and retry.`;
// }

// function topCounts(threats, col, n = 8) {
//   const m = new Map();
//   threats.forEach((t) => {
//     const k = String(t.data[col]);
//     m.set(k, (m.get(k) || 0) + 1);
//   });
//   return [...m.entries()]
//     .sort((a, b) => b[1] - a[1])
//     .slice(0, n)
//     .map(([label, value]) => ({ label, value }));
// }

// /* ---------- small presentational pieces ---------- */
// function SeverityBadge({ severity }) {
//   if (!severity) return <span className="badge-threat">Threat detected</span>;
//   return <span className={`sev sev--${severity}`}>{severity}</span>;
// }

// function SortHeader({ k, label, sortKey, sortDir, onSort }) {
//   const active = sortKey === k;
//   return (
//     <th aria-sort={active ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}>
//       <button type="button" className="th-btn" onClick={() => onSort(k)}>
//         <span>{label}</span>
//         <span className="th-arrow" aria-hidden="true">
//           {active ? (sortDir === 'asc' ? '▲' : '▼') : '↕'}
//         </span>
//       </button>
//     </th>
//   );
// }

// function BarList({ items }) {
//   const max = Math.max(1, ...items.map((i) => i.value));
//   return (
//     <ul className="bars">
//       {items.map((i) => (
//         <li key={i.label}>
//           <span className="bar-label" title={i.label}>{i.label}</span>
//           <span className="bar-track">
//             <span
//               className="bar-fill"
//               style={{ width: `${(i.value / max) * 100}%`, ...(i.color ? { '--bar': i.color } : {}) }}
//             />
//           </span>
//           <span className="bar-value">{num(i.value)}</span>
//         </li>
//       ))}
//     </ul>
//   );
// }

// function MetricsPanel({ metrics }) {
//   const pct = (value) => (value == null ? 'N/A' : `${(Number(value) * 100).toFixed(2)}%`);
//   const cm = metrics.confusion_matrix || { tn: 0, fp: 0, fn: 0, tp: 0 };
//   const values = [
//     ['Accuracy', metrics.accuracy],
//     ['Precision', metrics.precision],
//     ['Recall / TPR', metrics.tpr ?? metrics.recall],
//     ['F1 score', metrics.f1],
//     ['False positive rate', metrics.fpr],
//     ['Specificity', metrics.specificity],
//     ['Balanced accuracy', metrics.balanced_accuracy],
//     ['ROC-AUC', metrics.roc_auc],
//     ['PR-AUC', metrics.pr_auc],
//     ['MCC', metrics.mcc],
//   ];
//   return (
//     <>
//       <div className="metric-grid">
//         {values.map(([label, value]) => (
//           <div className="metric" key={label}>
//             <span className="metric-label">{label}</span>
//             <strong className="metric-value">{label === 'MCC' && value != null ? Number(value).toFixed(3) : pct(value)}</strong>
//           </div>
//         ))}
//       </div>
//       <div className="cm" role="group" aria-label="Confusion matrix">
//         <span />
//         <span className="cm-head">Predicted normal</span>
//         <span className="cm-head">Predicted attack</span>
//         <span className="cm-head">Actual normal</span>
//         <span className="cm-cell cm-cell--ok">{num(cm.tn)}<small>true negatives</small></span>
//         <span className="cm-cell cm-cell--bad">{num(cm.fp)}<small>false alarms</small></span>
//         <span className="cm-head">Actual attack</span>
//         <span className="cm-cell cm-cell--bad">{num(cm.fn)}<small>missed attacks</small></span>
//         <span className="cm-cell cm-cell--ok">{num(cm.tp)}<small>true positives</small></span>
//       </div>
//       <p className="note">
//         Calculated on {num(metrics.labelled_records)} labelled rows using the &quot;{metrics.label_column}&quot; column.
//         ROC-AUC and PR-AUC require both classes and a usable continuous model score. MCC ranges from -1 to +1.
//       </p>
//     </>
//   );
// }


// function ConsensusThreatRecords({ data }) {
//   // The three vote groups are shown in order: Attack majority, 50/50 Review, Normal majority.
//   const [search, setSearch] = useState('');
//   const [selectedRecord, setSelectedRecord] = useState(null);
//   const consensus = data.consensus || {};

//   // When the modal is open, stop the page behind it from scrolling and support Escape to close.
//   useEffect(() => {
//     if (!selectedRecord) return undefined;

//     const previousOverflow = document.body.style.overflow;
//     document.body.style.overflow = 'hidden';
//     const handleKeyDown = (event) => {
//       if (event.key === 'Escape') setSelectedRecord(null);
//     };
//     window.addEventListener('keydown', handleKeyDown);

//     return () => {
//       document.body.style.overflow = previousOverflow;
//       window.removeEventListener('keydown', handleKeyDown);
//     };
//   }, [selectedRecord]);

//   const groups = [
//     {
//       key: 'threat', title: 'Threat records', badge: 'ATTACK MAJORITY',
//       description: 'More than half of the successful models voted Attack. Unanimous rows (all models) are marked separately.',
//       records: data.threat_records || [], total: Number(consensus.attack_majority_records || 0),
//       className: 'consensus-record-group--threat',
//     },
//     {
//       key: 'review', title: '50/50 chance — Review records', badge: 'TIED VOTE',
//       description: 'Exactly half the successful models voted Attack and half voted Normal. These records need manual review.',
//       records: data.review_records || [], total: Number(consensus.tie_records || 0),
//       className: 'consensus-record-group--review',
//     },
//     {
//       key: 'normal', title: 'Normal records', badge: 'NORMAL MAJORITY',
//       description: 'More than half the successful models voted Normal. Rows where all models voted Normal are marked unanimous normal.',
//       records: data.normal_records || [], total: Number(consensus.normal_majority_records || 0),
//       className: 'consensus-record-group--normal',
//     },
//   ];

//   const matches = (item) => {
//     if (!search.trim()) return true;
//     const haystack = [item.row, item.models_voting_attack?.join(' '), item.models_voting_normal?.join(' '),
//       JSON.stringify(item.record || {}), item.actual_label, item.decision].join(' ').toLowerCase();
//     return haystack.includes(search.trim().toLowerCase());
//   };

//   const exportGroup = (group, records) => {
//     if (!records.length) return;
//     const featureKeys = [...new Set(records.flatMap((item) => Object.keys(item.record || {})))];
//     const headers = ['csv_row', 'group', 'attack_votes', 'normal_votes', 'models_compared', 'agreement_pct',
//       'models_voting_attack', 'models_voting_normal', 'actual_label', ...featureKeys];
//     const rows = records.map((item) => [item.row, item.decision, item.attack_votes, item.normal_votes,
//       item.models_compared, item.agreement_pct, (item.models_voting_attack || []).join('; '),
//       (item.models_voting_normal || []).join('; '), item.actual_label ?? '', ...featureKeys.map((k) => item.record?.[k] ?? '')]);
//     const csv = [headers, ...rows].map((row) => row.map(csvCell).join(',')).join('\r\n');
//     downloadText(`ai-siem-${group.key}-consensus-records.csv`, csv, 'text/csv;charset=utf-8');
//   };

//   // Return a readable label for the result stored by the backend.
//   const decisionLabel = (decision) => ({
//     unanimous_attack: 'Unanimous threat',
//     majority_attack: 'Threat majority',
//     review: 'Review — tied vote',
//     normal_majority: 'Normal majority',
//     unanimous_normal: 'Unanimous normal',
//   }[decision] || String(decision || 'Consensus result').replaceAll('_', ' '));

//   // The table now opens a centered modal instead of expanding details inside a clipped table cell.
//   const inspectButton = (item) => (
//     <button
//       type="button"
//       className="consensus-inspect-button"
//       onClick={() => setSelectedRecord(item)}
//       aria-haspopup="dialog"
//       aria-label={`Inspect CSV record ${item.row}`}
//     >
//       Inspect
//     </button>
//   );

//   const renderGroup = (group) => {
//     const filtered = group.records.filter(matches);
//     const recordColumns = Object.keys(group.records[0]?.record || {});
//     const chooseColumn = (regex) => recordColumns.find((col) => regex.test(col));
//     const preferred = [chooseColumn(/source.?ip|srcip|src(_ip)?$/i), chooseColumn(/destination.?ip|dstip|dst(_ip)?$/i),
//       chooseColumn(/destination.?port|dst.?port/i), chooseColumn(/flow.?duration/i), chooseColumn(/total.?fwd.?packets/i)].filter(Boolean);
//     const columns = [...new Set(preferred.length ? preferred : recordColumns.slice(0, 3))].slice(0, 4);

//     return (
//       <section className={`consensus-record-group ${group.className}`} key={group.key}>
//         <div className="consensus-record-group-head">
//           <div><h4>{group.title} <span className="consensus-group-badge">{group.badge}</span></h4><p>{group.description}</p></div>
//           <strong className="consensus-group-count">{num(group.total)} records</strong>
//         </div>
//         {group.total > group.records.length && <p className="consensus-preview-note">Showing {num(group.records.length)} of {num(group.total)} rows (API preview cap).</p>}
//         {!filtered.length ? (
//           <div className="empty"><strong>{group.total ? 'No matching records' : 'No records in this category'}</strong><span>{group.total ? 'Try a different search term.' : 'No CSV rows matched this voting category.'}</span></div>
//         ) : (
//           <div className="table-wrap consensus-records-table-wrap">
//             <table className="data-table consensus-records-table">
//               <thead><tr><th>CSV row</th><th>Model votes</th><th>Models voting Attack</th>{columns.map((c) => <th key={c}>{c}</th>)}<th>Actual label</th><th>Inspect record</th></tr></thead>
//               <tbody>{filtered.map((item) => (
//                 <tr key={`${group.key}-${item.row}`}>
//                   <td><strong>#{num(item.row)}</strong></td>
//                   <td>
//                     <span className={`vote-pill ${item.attack_votes === item.models_compared ? 'vote-pill--unanimous' : item.decision === 'majority_attack' ? 'vote-pill--majority' : 'vote-pill--review'}`}>{item.attack_votes}/{item.models_compared} Attack</span>
//                     <small className="vote-subtext">{item.normal_votes} Normal · {item.agreement_pct}% agreement</small>
//                     {item.attack_votes === item.models_compared && <small className="vote-subtext">Unanimous threat</small>}
//                     {group.key === 'normal' && item.normal_votes === item.models_compared && <small className="vote-subtext">Unanimous normal</small>}
//                   </td>
//                   <td className="vote-model-list">{(item.models_voting_attack || []).join(', ') || 'None'}</td>
//                   {columns.map((c) => <td key={c} title={String(item.record?.[c] ?? '')}>{item.record?.[c] == null ? '—' : String(item.record[c])}</td>)}
//                   <td>{item.actual_label == null ? 'Not supplied' : String(item.actual_label)}</td>
//                   <td>{inspectButton(item)}</td>
//                 </tr>
//               ))}</tbody>
//             </table>
//           </div>
//         )}
//         <button type="button" className="btn-ghost btn-ghost--accent consensus-group-export" onClick={() => exportGroup(group, filtered)} disabled={!filtered.length}>Export this group CSV</button>
//       </section>
//     );
//   };

//   const selectedVotes = selectedRecord?.model_votes || {};
//   const selectedFeatures = Object.entries(selectedRecord?.record || {});
//   const modal = selectedRecord && typeof document !== 'undefined' ? createPortal(
//     <div
//       className="consensus-inspector-overlay"
//       role="presentation"
//       onMouseDown={(event) => {
//         // Close only when the dark backdrop itself is clicked, not when the modal content is clicked.
//         if (event.target === event.currentTarget) setSelectedRecord(null);
//       }}
//     >
//       <section className="consensus-inspector-modal" role="dialog" aria-modal="true" aria-labelledby="consensus-inspector-title">
//         <header className="consensus-inspector-head">
//           <div className="consensus-inspector-heading-copy">
//             <h3 id="consensus-inspector-title">Traffic record inspection</h3>
//             <p>CSV row #{num(selectedRecord.row)} · {decisionLabel(selectedRecord.decision)}</p>
//           </div>
//           <button type="button" className="consensus-inspector-close" onClick={() => setSelectedRecord(null)} aria-label="Close record inspection" title="Close">
//             <span aria-hidden="true">×</span>
//           </button>
//         </header>

//         <div className="consensus-inspector-content">
//           <div className="consensus-inspector-summary-grid">
//             <div><span>Attack votes</span><strong className="is-attack">{num(selectedRecord.attack_votes)}</strong></div>
//             <div><span>Normal votes</span><strong className="is-normal">{num(selectedRecord.normal_votes)}</strong></div>
//             <div><span>Models compared</span><strong>{num(selectedRecord.models_compared)}</strong></div>
//             <div><span>Agreement</span><strong>{Number(selectedRecord.agreement_pct || 0).toFixed(2)}%</strong></div>
//           </div>

//           <section className="consensus-inspector-section">
//             <h4>Individual model votes</h4>
//             <div className="consensus-inspector-votes">
//               {Object.entries(selectedVotes).map(([model, vote]) => (
//                 <span key={model} className={`vote-chip ${String(vote).toLowerCase() === 'attack' ? 'vote-chip--attack' : 'vote-chip--normal'}`}>
//                   <b>{model}</b><span>{String(vote)}</span>
//                 </span>
//               ))}
//               {Object.keys(selectedVotes).length === 0 && <p className="note">Individual model votes are not available for this record.</p>}
//             </div>
//           </section>

//           <section className="consensus-inspector-section">
//             <h4>Original CSV record features</h4>
//             {selectedFeatures.length ? (
//               <div className="consensus-inspector-feature-grid">
//                 {selectedFeatures.map(([key, value]) => (
//                   <div className="consensus-inspector-feature" key={key}>
//                     <span>{key}</span>
//                     <b>{value == null ? '—' : (typeof value === 'object' ? JSON.stringify(value) : String(value))}</b>
//                   </div>
//                 ))}
//               </div>
//             ) : <p className="note">Original feature values were not returned for this record.</p>}
//           </section>

//           <div className="consensus-inspector-actual-label">
//             <span>Ground-truth label</span>
//             <strong>{selectedRecord.actual_label == null ? 'Not supplied in uploaded CSV' : String(selectedRecord.actual_label)}</strong>
//           </div>
//           <p className="consensus-inspector-note">Model voting is a consensus signal, not proof that traffic is malicious or safe. Use the ground-truth label and security investigation to validate the result.</p>
//         </div>
//       </section>
//     </div>,
//     document.body
//   ) : null;

//   return (
//     <>
//       <section className="consensus-records-panel">
//         <div className="consensus-records-heading"><div><h3 className="card-title">Consensus classification of individual CSV records</h3><p className="note note--flush">Every model evaluated the same CSV records. Categories are listed in order: Attack majority, 50/50 review, then Normal majority.</p></div><span className="tag tag-hot">{consensus.models_compared || 0} successful models</span></div>
//         <div className="consensus-records-toolbar"><p className="note note--flush">Unanimous Attack is highlighted as the strongest agreement signal. A model vote is not ground-truth proof of malicious traffic.</p><div className="consensus-record-actions"><input className="search-input" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search row, IP, port, model..." aria-label="Search consensus record groups" /></div></div>
//         {groups.map(renderGroup)}
//         <p className="consensus-caveat">Interpretation: Attack/Normal categories use the majority vote. Exactly 50% Attack votes are marked Review. Unanimous agreement is a strong signal, not proof; validate with labels and analyst investigation.</p>
//       </section>
//       {modal}
//     </>
//   );
// }

// function CompareTable({ data }) {
//   const ag = data.agreement;
//   const consensus = data.consensus;
//   const hasMetrics = data.models.some((model) => model.metrics);
//   return (
//     <>
//       <div className="run-info">
//         <span className="tag">{DATASET_SHORT[data.dataset] || data.dataset}</span>
//         <span className="tag">{data.file}</span>
//         <span className="tag">{num(data.total_records)} records</span>
//       </div>
//       {consensus && (
//         <section className="consensus-panel">
//           <div className="card-head">
//             <div>
//               <h3 className="card-title">AI consensus detection</h3>
//               <p className="note note--flush">All models analyze the same CSV rows. Unanimous Attack is separated from majority-only Attack and rows needing review.</p>
//             </div>
//             <span className="tag tag-hot">{consensus.models_compared} models</span>
//           </div>
//           <div className="consensus-grid">
//             <div className="consensus-stat consensus-stat--confirmed"><span>Unanimous threats (all models)</span><strong>{num(consensus.unanimous_threats)}</strong></div>
//             <div className="consensus-stat"><span>Majority-only threats</span><strong>{num(consensus.majority_only_threats)}</strong></div>
//             <div className="consensus-stat"><span>All-model normal</span><strong>{num(consensus.unanimous_normal)}</strong></div>
//             <div className="consensus-stat"><span>Split / review</span><strong>{num(consensus.records_requiring_review)}</strong></div>
//             <div className="consensus-stat"><span>Tied votes</span><strong>{num(consensus.tie_records)}</strong></div>
//             <div className="consensus-stat"><span>Majority agreement</span><strong>{consensus.average_majority_agreement_pct}%</strong></div>
//           </div>
//           {consensus.metrics_excluding_ties && (
//             <div className="consensus-metrics">
//               <span>Consensus F1: <strong>{(consensus.metrics_excluding_ties.f1 * 100).toFixed(2)}%</strong></span>
//               <span>Consensus FPR: <strong>{(consensus.metrics_excluding_ties.fpr * 100).toFixed(2)}%</strong></span>
//               <span>Evaluated rows (ties excluded): <strong>{num(consensus.metrics_excluding_ties.labelled_records)}</strong></span>
//             </div>
//           )}
//         </section>
//       )}
//       {ag && (
//         <div className="agree">
//           <div className="agree-bar" role="img" aria-label="How many records the models agree on">
//             <span className="agree-seg agree-seg--threat" style={{ flexGrow: ag.unanimous_threat }} />
//             <span className="agree-seg agree-seg--split" style={{ flexGrow: ag.split }} />
//             <span className="agree-seg agree-seg--normal" style={{ flexGrow: ag.unanimous_normal }} />
//           </div>
//           <ul className="agree-legend">
//             <li><i className="dot dot--threat" />All models flag threat: {num(ag.unanimous_threat)}</li>
//             <li><i className="dot dot--split" />Models disagree: {num(ag.split)}</li>
//             <li><i className="dot dot--normal" />All models see normal: {num(ag.unanimous_normal)}</li>
//           </ul>
//           <p className="note">Average majority agreement: {ag.average_majority_agreement_pct}%</p>
//         </div>
//       )}
//       <div className="table-wrap">
//         <table className="data-table">
//           <thead>
//             <tr>
//               <th>Model</th><th className="is-num">Threats</th><th className="is-num">Threat rate</th>
//               <th className="is-num">Time</th>{hasMetrics && <th className="is-num">F1</th>}
//               {hasMetrics && <th className="is-num">FPR</th>}
//               <th className="is-num">Agreement (non-ties)</th>
//             </tr>
//           </thead>
//           <tbody>
//             {data.models.map((model) => model.status === 'ok' ? (
//               <tr key={model.model}>
//                 <td>{MODEL_SHORT[model.model] || model.model}</td>
//                 <td className="is-num">{num(model.threats)}</td>
//                 <td className="is-num">{model.threat_rate}%</td>
//                 <td className="is-num">{model.seconds}s</td>
//                 {hasMetrics && <td className="is-num">{model.metrics ? `${(model.metrics.f1 * 100).toFixed(2)}%` : 'N/A'}</td>}
//                 {hasMetrics && <td className="is-num">{model.metrics?.fpr != null ? `${(model.metrics.fpr * 100).toFixed(2)}%` : 'N/A'}</td>}
//                 <td className="is-num">{model.agrees_with_majority != null ? `${model.agrees_with_majority}%` : 'N/A'}</td>
//               </tr>
//             ) : (
//               <tr key={model.model}><td>{MODEL_SHORT[model.model] || model.model}</td><td className="is-error" colSpan={hasMetrics ? 6 : 4}>Could not run: {model.detail}</td></tr>
//             ))}
//           </tbody>
//         </table>
//       </div>
//       {/* Row-level result groups are shown once, after the model summary table. */}
//       {consensus && <ConsensusThreatRecords data={data} />}
//     </>
//   );
// }

// function HistoryTable({ history }) {
//   return (
//     <div className="table-wrap">
//       <table className="data-table">
//         <thead><tr><th>Time</th><th>Dataset</th><th>Model</th><th>File</th><th className="is-num">Records</th><th className="is-num">Threats</th><th className="is-num">Threat rate</th><th className="is-num">Time</th></tr></thead>
//         <tbody>{history.map((item) => {
//           const total = Number(item.total_records ?? item.total ?? 0);
//           const threats = Number(item.detected_threats ?? item.threats ?? 0);
//           const rate = total ? (100 * threats / total) : 0;
//           const created = item.created_at ? new Date(item.created_at) : (item.at ? new Date(item.at) : null);
//           return (
//             <tr key={item.id}>
//               <td>{created && !Number.isNaN(created.getTime()) ? created.toLocaleString() : '—'}</td>
//               <td>{DATASET_SHORT[item.dataset] || item.dataset}</td>
//               <td>{MODEL_SHORT[item.model] || item.model}</td>
//               <td className="cell-file" title={item.filename || item.fileName}>{item.filename || item.fileName || '—'}</td>
//               <td className="is-num">{num(total)}</td><td className="is-num">{num(threats)}</td>
//               <td className="is-num">{rate.toFixed(1)}%</td><td className="is-num">{Number(item.elapsed_seconds || 0).toFixed(2)}s</td>
//             </tr>
//           );
//         })}</tbody>
//       </table>
//     </div>
//   );
// }

// function AlertsTable({ alerts, onStatusChange, statusBusyId, onInspect }) {
//   if (!alerts.length) return <div className="empty"><strong>No stored alerts</strong><span>Run a scan to create persistent alert records.</span></div>;
//   return (
//     <div className="table-wrap">
//       <table className="data-table">
//         <thead><tr><th>Alert</th><th>Time</th><th>Dataset / model</th><th>CSV row</th><th>Severity</th><th className="is-num">Score</th><th>Source IP</th><th>Destination IP</th><th>Status</th><th>Update</th><th>Inspect</th></tr></thead>
//         <tbody>{alerts.map((alert) => (
//           <tr key={alert.id}>
//             <td>#{alert.id}</td><td>{new Date(alert.created_at).toLocaleString()}</td>
//             <td>{DATASET_SHORT[alert.dataset] || alert.dataset} / {MODEL_SHORT[alert.model] || alert.model}</td>
//             <td>#{alert.row_number}</td><td><span className={`sev sev--${alert.severity}`}>{alert.severity}</span></td>
//             <td className="is-num">{Number(alert.model_score).toFixed(3)}</td>
//             <td>{alert.source_ip || '—'}</td><td>{alert.destination_ip || '—'}</td>
//             <td><span className={`status-pill status-pill--${alert.status}`}>{alert.status}</span></td>
//             <td>
//               <select className="field-input select-sm" value={alert.status} disabled={statusBusyId === alert.id} onChange={(event) => onStatusChange(alert.id, event.target.value)} aria-label={`Update alert ${alert.id} status`}>
//                 <option value="new">New</option><option value="reviewed">Reviewed</option><option value="resolved">Resolved</option>
//               </select>
//             </td>
//             <td><button type="button" className="btn-ghost" onClick={() => onInspect(alert)}>Inspect</button></td>
//           </tr>
//         ))}</tbody>
//       </table>
//     </div>
//   );
// }

// /* ---------- main app ---------- */
// export default function App() {
//   const [dataset, setDataset] = useState('cicids2017');
//   const [modelType, setModelType] = useState('fcnn');
//   const [file, setFile] = useState(null);
//   const [loading, setLoading] = useState(false);
//   const [result, setResult] = useState(null);
//   const [lastRun, setLastRun] = useState(null);
//   const [error, setError] = useState(null);
//   const [selectedThreat, setSelectedThreat] = useState(null);
//   const [searchTerm, setSearchTerm] = useState('');
//   const [toast, setToast] = useState(null);
//   const [engine, setEngine] = useState('checking');
//   const [tab, setTab] = useState('feed');
//   const [sortKey, setSortKey] = useState('@score');
//   const [sortDir, setSortDir] = useState('desc');
//   const [page, setPage] = useState(1);
//   const [pageSize, setPageSize] = useState(25);
//   const [visibleCols, setVisibleCols] = useState(null);
//   const [showColMenu, setShowColMenu] = useState(false);
//   const [catCol, setCatCol] = useState(null);
//   const [compareResult, setCompareResult] = useState(null);
//   const [comparing, setComparing] = useState(false);
//   const [compareError, setCompareError] = useState(null);
//   const [history, setHistory] = useState([]);
//   const [alerts, setAlerts] = useState([]);
//   const [alertsLoading, setAlertsLoading] = useState(false);
//   const [statusBusyId, setStatusBusyId] = useState(null);
//   const [alertStatusFilter, setAlertStatusFilter] = useState('all');
//   const [profile, setProfile] = useState(null);
//   const [profileLoading, setProfileLoading] = useState(false);
//   const [sevFilter, setSevFilter] = useState('all');
//   const [schemaCheck, setSchemaCheck] = useState(null);
//   const [backendOutdated, setBackendOutdated] = useState(false);

//   const notify = (msg) => {
//     setToast(msg);
//     setTimeout(() => setToast(null), 3500);
//   };

//   // Real backend status. The long timeout covers free-tier cold starts (30-60 s).
//   const checkEngine = useCallback(() => {
//     setEngine('checking');
//     axios
//       .get(`${API_URL}/health`, { timeout: 70000 })
//       .then(() => {
//         setEngine('online');
//         // Only the current backend answers "/" with this service name; older ones return 404
//         axios
//           .get(`${API_URL}/`, { timeout: 15000 })
//           .then((r) => setBackendOutdated(!String(r.data?.version || '').startsWith('4.')))
//           .catch(() => setBackendOutdated(true));
//       })
//       .catch((err) => setEngine(err.response ? 'online' : 'offline'));
//   }, []);

//   const refreshHistory = useCallback(async () => {
//     try {
//       const response = await axios.get(`${API_URL}/history?limit=50`, { timeout: 30000 });
//       setHistory(response.data.items || []);
//     } catch (err) {
//       console.warn('[AI-SIEM] Could not load persistent scan history:', err.message);
//     }
//   }, []);

//   const refreshAlerts = useCallback(async () => {
//     setAlertsLoading(true);
//     try {
//       const response = await axios.get(`${API_URL}/alerts?limit=250`, { timeout: 30000 });
//       setAlerts(response.data.items || []);
//     } catch (err) {
//       console.warn('[AI-SIEM] Could not load persistent alerts:', err.message);
//     } finally {
//       setAlertsLoading(false);
//     }
//   }, []);

//   useEffect(() => {
//     checkEngine();
//     refreshHistory();
//     refreshAlerts();
//   }, [checkEngine, refreshHistory, refreshAlerts]);

//   // Ask the backend to profile a newly selected CSV before the expensive model scan.
//   useEffect(() => {
//     if (!file) {
//       setProfile(null);
//       return undefined;
//     }
//     let cancelled = false;
//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('file', file);
//     setProfileLoading(true);
//     axios.post(`${API_URL}/inspect`, formData, { timeout: 90000 })
//       .then((response) => {
//         if (!cancelled) setProfile(response.data);
//       })
//       .catch((err) => {
//         if (!cancelled) setProfile({ error: errorMessage(err) });
//       })
//       .finally(() => {
//         if (!cancelled) setProfileLoading(false);
//       });
//     return () => { cancelled = true; };
//   }, [file, dataset]);

//   // Escape closes the inspector and the column menu
//   useEffect(() => {
//     if (!selectedThreat && !showColMenu) return undefined;
//     const onKey = (e) => {
//       if (e.key === 'Escape') {
//         setSelectedThreat(null);
//         setShowColMenu(false);
//       }
//     };
//     window.addEventListener('keydown', onKey);
//     return () => window.removeEventListener('keydown', onKey);
//   }, [selectedThreat, showColMenu]);

//   // Compare the CSV header with the columns the chosen dataset's model needs
//   useEffect(() => {
//     if (!file) {
//       setSchemaCheck(null);
//       return undefined;
//     }
//     let cancelled = false;
//     (async () => {
//       try {
//         const [{ data }, header] = await Promise.all([
//           axios.get(`${API_URL}/schema/${dataset}`, { timeout: 90000 }),
//           readCsvHeader(file),
//         ]);
//         if (cancelled) return;
//         const have = new Set(header);
//         setSchemaCheck({
//           dataset,
//           required: data.required_columns.length,
//           missing: data.required_columns.filter((c) => !have.has(c)),
//         });
//       } catch {
//         if (!cancelled) setSchemaCheck(null); // older backend or unreadable file: skip the check
//       }
//     })();
//     return () => {
//       cancelled = true;
//     };
//   }, [file, dataset]);

//   const handleFile = (e) => {
//     const f = e.target.files[0];
//     if (!f) return;
//     if (!f.name.toLowerCase().endsWith('.csv')) {
//       setError('Only .csv files are supported. Export your security logs as CSV and try again.');
//       return;
//     }
//     if (f.size > MAX_UPLOAD_MB * 1024 * 1024) {
//       setError(`This file is ${formatBytes(f.size)}. The upload limit is ${MAX_UPLOAD_MB} MB.`);
//       return;
//     }
//     setError(null);
//     setFile(f);
//     setProfile(null);
//     setResult(null);
//     setCompareResult(null);
//     setCompareError(null);
//   };

//   const handleScan = async (e) => {
//     e.preventDefault();
//     if (!file) {
//       setError('Please upload a valid security log CSV file.');
//       return;
//     }

//     setLoading(true);
//     setError(null);
//     setResult(null);
//     setSelectedThreat(null);

//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('model_type', modelType);
//     formData.append('file', file);

//     try {
//       // Do not attach onUploadProgress here. Some browsers trigger a CORS
//       // preflight for upload progress listeners; diagnose/favor mobile compatibility.
//       const response = await axios.post(`${API_URL}/predict`, formData, {
//         timeout: 600000,
//       });
//       const data = response.data;
//       const hasScores = Array.isArray(data.threat_meta) && data.threat_meta.length > 0;

//       setResult(data);
//       setSearchTerm('');
//       setSevFilter('all');
//       setPage(1);
//       setVisibleCols(null);
//       setCatCol(null);
//       setSortKey(hasScores ? '@score' : '@row');
//       setSortDir(hasScores ? 'desc' : 'asc');
//       setLastRun({ dataset, model: modelType, fileName: file.name, scanId: data.scan_id });
//       setEngine('online');
//       await Promise.all([refreshHistory(), refreshAlerts()]);
//       notify(`Scan #${data.scan_id} completed and saved to scan history.`);
//     } catch (error) {
//       console.error("Prediction request failed:", error);
//       console.error("Request URL:", error.config?.url || `${API_URL}/predict`);
//       console.error("HTTP status:", error.response?.status);
//       console.error("Server response:", error.response?.data);
//       console.error("Error message:", error.message);

//       setError(
//         error.response
//           ? `Backend returned HTTP ${error.response.status}: ${typeof error.response.data?.detail === 'string' ? error.response.data.detail : JSON.stringify(error.response.data || {})}`
//           : `Connection failed: ${error.message}. Request URL: ${error.config?.url || `${API_URL}/predict`}`
//       );
//       if (!error.response) setEngine('offline');
//     } finally {
//       setLoading(false);
//     }
//   };

//   const handleCompare = async () => {
//     if (!file) {
//       setCompareError('Upload a CSV log first, then run the comparison.');
//       return;
//     }
//     setComparing(true);
//     setCompareError(null);

//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('file', file);

//     try {
//       const response = await axios.post(`${API_URL}/compare`, formData, {
//         timeout: 1200000,
//       });
//       setCompareResult({ ...response.data, file: file.name });
//       notify('Model comparison completed.');
//     } catch (error) {
//       console.error("Model comparison request failed:", error);
//       console.error("Request URL:", error.config?.url || `${API_URL}/compare`);
//       console.error("HTTP status:", error.response?.status);
//       console.error("Server response:", error.response?.data);
//       console.error("Error message:", error.message);
//       setCompareError(
//         error.response
//           ? `Backend returned HTTP ${error.response.status}: ${typeof error.response.data?.detail === 'string' ? error.response.data.detail : JSON.stringify(error.response.data || {})}`
//           : `Connection failed: ${error.message}. Request URL: ${error.config?.url || `${API_URL}/compare`}`
//       );
//     } finally {
//       setComparing(false);
//     }
//   };

//   /* ----- derived data ----- */
//   const threats = useMemo(() => {
//     if (!result || !result.threat_details) return [];
//     const meta = result.threat_meta || [];
//     return result.threat_details.map((data, id) => ({ id, data, meta: meta[id] || null }));
//   }, [result]);

//   const hasMeta = threats.length > 0 && threats[0].meta !== null;
//   const allCols = useMemo(() => (threats.length ? Object.keys(threats[0].data) : []), [threats]);
//   const defaultCols = useMemo(
//     () => allCols.filter((c) => c !== 'predicted_status').slice(0, 3),
//     [allCols]
//   );
//   const shownCols = visibleCols ? allCols.filter((c) => visibleCols.includes(c)) : defaultCols;

//   const filteredThreats = useMemo(() => {
//     const q = searchTerm.trim().toLowerCase();
//     return threats.filter((t) => {
//       if (sevFilter !== 'all' && t.meta?.severity !== sevFilter) return false;
//       if (!q) return true;
//       return (
//         Object.values(t.data).some((val) => String(val).toLowerCase().includes(q)) ||
//         Boolean(t.meta && t.meta.severity.includes(q))
//       );
//     });
//   }, [threats, searchTerm, sevFilter]);

//   const sortedThreats = useMemo(() => {
//     const dir = sortDir === 'asc' ? 1 : -1;
//     return [...filteredThreats].sort((a, b) => {
//       let r;
//       if (sortKey === '@row') r = a.id - b.id;
//       else if (sortKey === '@score') r = compareValues(a.meta?.score, b.meta?.score);
//       else if (sortKey === '@severity') {
//         r = (SEV_RANK[a.meta?.severity] || 0) - (SEV_RANK[b.meta?.severity] || 0)
//           || compareValues(a.meta?.score, b.meta?.score);
//       } else r = compareValues(a.data[sortKey], b.data[sortKey]);
//       return r * dir;
//     });
//   }, [filteredThreats, sortKey, sortDir]);

//   const pageCount = Math.max(1, Math.ceil(sortedThreats.length / pageSize));
//   const safePage = Math.min(page, pageCount);
//   const pageRows = sortedThreats.slice((safePage - 1) * pageSize, safePage * pageSize);
//   const rangeStart = sortedThreats.length ? (safePage - 1) * pageSize + 1 : 0;
//   const rangeEnd = Math.min(safePage * pageSize, sortedThreats.length);

//   const threatRate = useMemo(() => {
//     if (!result || !result.summary) return 0;
//     const total = Number(result.summary.total_records);
//     const flagged = Number(result.summary.detected_threats);
//     return total > 0 ? Math.min(100, (flagged / total) * 100) : 0;
//   }, [result]);

//   const analytics = useMemo(() => {
//     if (!threats.length) return null;
//     const sev = { high: 0, medium: 0, low: 0 };
//     threats.forEach((t) => {
//       if (t.meta && t.meta.severity in sev) sev[t.meta.severity] += 1;
//     });
//     return {
//       sev,
//       hasSev: sev.high + sev.medium + sev.low > 0,
//       catCols: findCategoricalCols(threats, allCols),
//       timeline: buildTimeline(threats, allCols),
//     };
//   }, [threats, allCols]);

//   const truncated = Boolean(result?.summary?.threats_truncated);
//   const sevTotals = result?.summary?.severity_counts || (analytics ? analytics.sev : null);
//   const catCols = analytics ? analytics.catCols : [];
//   const activeCat =
//     catCol && catCols.includes(catCol)
//       ? catCol
//       : catCols.find((c) => /attack|cat|proto|service|label|port|\bip\b|addr/i.test(c)) || catCols[0] || null;
//   const topList = useMemo(() => (activeCat ? topCounts(threats, activeCat) : []), [threats, activeCat]);

//   /* ----- handlers ----- */
//   const onSort = (key) => {
//     setPage(1);
//     if (key === sortKey) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
//     else {
//       setSortKey(key);
//       setSortDir(key === '@score' || key === '@severity' ? 'desc' : 'asc');
//     }
//   };

//   const toggleCol = (c) =>
//     setVisibleCols((cur) => {
//       const base = cur || defaultCols;
//       return base.includes(c) ? base.filter((x) => x !== c) : [...base, c];
//     });

//   const exportRows = () =>
//     sortedThreats.map(({ id, data, meta }) => ({
//       row: meta?.row || id + 1,
//       ...(meta ? { severity: meta.severity, model_score: meta.score, alert_id: meta.alert_id } : {}),
//       ...data,
//     }));

//   const exportName = () => {
//     const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, '');
//     const run = lastRun || { dataset, model: modelType };
//     return `ai-siem-threats-${run.dataset}-${run.model}-${stamp}`;
//   };

//   const exportCsv = () => {
//     const rows = exportRows();
//     if (!rows.length) return;
//     const cols = Object.keys(rows[0]);
//     const text = [cols.map(csvCell).join(','), ...rows.map((r) => cols.map((c) => csvCell(r[c])).join(','))].join('\n');
//     downloadText(`${exportName()}.csv`, text, 'text/csv;charset=utf-8');
//     notify(`Exported ${num(rows.length)} threats as CSV.`);
//   };

//   const exportJson = () => {
//     const rows = exportRows();
//     if (!rows.length) return;
//     downloadText(`${exportName()}.json`, JSON.stringify(rows, null, 2), 'application/json');
//     notify(`Exported ${num(rows.length)} threats as JSON.`);
//   };

//   // Rebuild the uploaded CSV in the browser and append every row's model output.
//   // The API returns prediction arrays so the backend does not need to echo all benign rows.
//   const exportFullScanCsv = async () => {
//     if (!file || !Array.isArray(result?.all_predictions)) {
//       notify('Run a scan with the selected CSV before exporting the complete result.');
//       return;
//     }
//     try {
//       const parsed = parseCsvDocument(await file.text());
//       if (parsed.length < 2) throw new Error('The selected CSV has no data rows.');
//       const headers = parsed[0];
//       const rows = parsed.slice(1);
//       if (rows.length !== result.all_predictions.length) {
//         throw new Error(`CSV rows (${rows.length}) do not match predictions (${result.all_predictions.length}).`);
//       }
//       const outputHeaders = [...headers, 'predicted_status', 'model_score'];
//       const outputRows = rows.map((row, index) => {
//         const padded = headers.map((_, col) => row[col] ?? '');
//         return [...padded, result.all_predictions[index], result.all_scores?.[index] ?? ''];
//       });
//       const csv = [outputHeaders, ...outputRows].map((row) => row.map(csvCell).join(',')).join('\r\n');
//       downloadText(`${exportName()}-complete.csv`, csv, 'text/csv;charset=utf-8');
//       notify(`Exported all ${num(rows.length)} records with predictions.`);
//     } catch (err) {
//       setError(`Complete export failed: ${err.message}`);
//     }
//   };

//   const handleAlertStatus = async (alertId, status) => {
//     setStatusBusyId(alertId);
//     try {
//       await axios.patch(`${API_URL}/alerts/${alertId}`, { status }, { timeout: 30000 });
//       await refreshAlerts();
//       setSelectedThreat((current) => current && current.meta?.alert_id === alertId
//         ? { ...current, meta: { ...current.meta, status } }
//         : current);
//       notify(`Alert #${alertId} marked ${status}.`);
//     } catch (err) {
//       setError(`Could not update alert status: ${errorMessage(err)}`);
//     } finally {
//       setStatusBusyId(null);
//     }
//   };

//   const handleClearHistory = async () => {
//     try {
//       await axios.delete(`${API_URL}/history`, { timeout: 30000 });
//       await refreshHistory();
//       notify('Persistent scan history cleared.');
//     } catch (err) {
//       setError(`Could not clear history: ${errorMessage(err)}`);
//     }
//   };

//   const handleRowKey = (e, threat) => {
//     if (e.key === 'Enter' || e.key === ' ') {
//       e.preventDefault();
//       setSelectedThreat(threat);
//     }
//   };

//   const busy = loading || comparing;
//   const engineText = {
//     checking: 'Waking up engine...',
//     online: 'API online · models load on demand',
//     offline: 'Backend offline',
//   }[engine];
//   const sortProps = { sortKey, sortDir, onSort };

//   return (
//     <div className="siem">
//       {/* TOAST */}
//       {toast && (
//         <div className="toast" role="status" aria-live="polite">
//           <span className="toast-dot" />
//           <span>
//             <strong>AI-SIEM:</strong> {toast}
//           </span>
//         </div>
//       )}

//       {/* HEADER */}
//       <header className="siem-header">
//         <div className="brand">
//           <svg className="brand-logo" viewBox="0 0 32 32" aria-hidden="true">
//             <path d="M16 3l11 4v8c0 7-4.6 12.3-11 14C9.6 27.3 5 22 5 15V7z" />
//             <path d="M11 16l3.5 3.5L21 12.5" />
//           </svg>
//           <div>
//             <h1 className="brand-title">AI-SIEM</h1>
//             <p className="brand-tagline">
//               AI-driven Security Information and Event Management for intrusion detection
//             </p>
//           </div>
//         </div>
//         <div className={`engine-status ${busy ? 'is-busy' : `is-${engine}`}`}>
//           <span className="engine-dot" />
//           <span>{busy ? 'Analyzing logs' : engineText}</span>
//           {!busy && engine === 'offline' && (
//             <button type="button" className="link-btn" onClick={checkEngine}>Retry</button>
//           )}
//         </div>
//       </header>

//       {API_URL_MISSING && (
//         <div className="alert-warn" role="alert" style={{ margin: '12px 24px' }}>
//           <strong>API URL not set.</strong> This build was made without VITE_API_URL, so it is calling{' '}
//           {API_HOST}. Set VITE_API_URL on the static site and redeploy with a cleared build cache.
//         </div>
//       )}
//       {engine === 'online' && backendOutdated && (
//         <div className="alert-warn" role="alert" style={{ margin: '12px 24px' }}>
//           <strong>Outdated backend.</strong> The server at {API_HOST} is not running the latest code, so scans
//           may fail with errors such as a missing saved_models file. Redeploy the backend service from the
//           latest commit, then reload this page.
//         </div>
//       )}

//       <main className="layout">
//         {/* LEFT: SCAN CONTROLS */}
//         <section className="panel controls" aria-labelledby="controls-title">
//           <div className="panel-head">
//             <h2 className="panel-title" id="controls-title">Scan setup</h2>
//             <span className="tag">v4.0 · M2</span>
//           </div>

//           <form onSubmit={handleScan} className="scan-form">
//             <div>
//               <label className="field-label" htmlFor="dataset">Target dataset</label>
//               <select id="dataset" className="field-input" value={dataset} onChange={(e) => setDataset(e.target.value)}>
//                 {DATASETS.map((d) => (
//                   <option key={d.value} value={d.value}>{d.label}</option>
//                 ))}
//               </select>
//             </div>

//             <div>
//               <label className="field-label" htmlFor="model">Detection model</label>
//               <select id="model" className="field-input" value={modelType} onChange={(e) => setModelType(e.target.value)}>
//                 {MODELS.map((m) => (
//                   <option key={m.value} value={m.value}>{m.label}</option>
//                 ))}
//               </select>
//             </div>

//             <div>
//               <label className="field-label" htmlFor="logs">Security logs (CSV)</label>
//               <div className={`dropzone ${file ? 'has-file' : ''}`}>
//                 <input id="logs" type="file" accept=".csv,text/csv,application/vnd.ms-excel" className="dropzone-input" onChange={handleFile} />
//                 <svg className="dropzone-icon" viewBox="0 0 24 24" aria-hidden="true">
//                   <path d="M12 16V4M7 9l5-5 5 5M4 16v3a1 1 0 001 1h14a1 1 0 001-1v-3" />
//                 </svg>
//                 {file ? (
//                   <>
//                     <span className="dropzone-file">{file.name}</span>
//                     <span className="dropzone-meta">{formatBytes(file.size)}</span>
//                   </>
//                 ) : (
//                   <span>
//                     Drag a CSV log here or <span className="dropzone-link">browse</span>
//                     <span className="dropzone-meta">CSV only, up to {MAX_UPLOAD_MB} MB</span>
//                   </span>
//                 )}
//               </div>
//               {schemaCheck && schemaCheck.dataset === dataset && schemaCheck.missing.length > 0 && (
//                 <div className="alert-warn" role="alert">
//                   <strong>Columns missing.</strong> This file lacks {schemaCheck.missing.length} of the{' '}
//                   {schemaCheck.required} columns the {DATASET_SHORT[dataset]} model needs, such as{' '}
//                   {schemaCheck.missing.slice(0, 3).map((c) => `"${c}"`).join(', ')}. Check the dataset
//                   selection or the file before scanning.
//                 </div>
//               )}
//               {schemaCheck && schemaCheck.dataset === dataset && schemaCheck.missing.length === 0 && (
//                 <p className="field-ok">All {schemaCheck.required} required columns found.</p>
//               )}
//               {(profileLoading || profile) && (
//                 <div className="profile-card">
//                   <div className="card-head">
//                     <h3 className="card-title">Dataset profile</h3>
//                     <span className="tag">Pre-scan check</span>
//                   </div>
//                   {profileLoading && <p className="note">Inspecting CSV structure and feature quality…</p>}
//                   {profile?.error && <p className="profile-error">{profile.error}</p>}
//                   {profile && !profile.error && (
//                     <>
//                       <div className="profile-grid">
//                         <div><span>Records</span><strong>{num(profile.total_records)}</strong></div>
//                         <div><span>Columns</span><strong>{num(profile.total_columns)}</strong></div>
//                         <div><span>Missing cells</span><strong>{num(profile.missing_cells)}</strong></div>
//                         <div><span>Duplicates</span><strong>{num(profile.duplicate_rows)}</strong></div>
//                         <div><span>Numeric</span><strong>{num(profile.numeric_features)}</strong></div>
//                         <div><span>Categorical</span><strong>{num(profile.categorical_features)}</strong></div>
//                       </div>
//                       <p className={profile.schema_valid ? 'field-ok' : 'profile-error'}>
//                         {profile.schema_valid ? 'Dataset schema matches the selected model.' : `Schema mismatch: ${profile.missing_required_columns.length} required columns are missing.`}
//                       </p>
//                       {profile.drift && (
//                         <div className={`drift-card ${profile.drift.changed_feature_count > 0 ? 'drift-card--warning' : ''}`}>
//                           <strong>Batch drift screening</strong>
//                           {!profile.drift.has_baseline ? (
//                             <p>No previous successful scan exists for this dataset yet. The first scan creates the baseline.</p>
//                           ) : (
//                             <>
//                               <p>{profile.drift.message} {num(profile.drift.changed_feature_count)} of {num(profile.drift.features_checked)} numeric features crossed the screening threshold.</p>
//                               {profile.drift.changed_features?.length > 0 && (
//                                 <div className="chips">{profile.drift.changed_features.slice(0, 5).map((item) => <span className="chip" key={item.feature}>{item.feature}: {item.mean_shift_in_baseline_std}σ</span>)}</div>
//                               )}
//                               <small>Heuristic comparison with the last successful scan; not proof of an attack or model degradation.</small>
//                             </>
//                           )}
//                         </div>
//                       )}
//                       {profile.preview_rows?.length > 0 && (
//                         <details className="preview-details">
//                           <summary>Preview first {profile.preview_rows.length} rows</summary>
//                           <div className="table-wrap preview-wrap">
//                             <table className="data-table">
//                               <thead><tr>{profile.preview_columns.map((col) => <th key={col}>{col}</th>)}</tr></thead>
//                               <tbody>{profile.preview_rows.map((row, index) => (
//                                 <tr key={index}>{profile.preview_columns.map((col) => <td key={col}>{row[col] == null ? '—' : String(row[col])}</td>)}</tr>
//                               ))}</tbody>
//                             </table>
//                           </div>
//                         </details>
//                       )}
//                     </>
//                   )}
//                 </div>
//               )}
//             </div>

//             <button type="submit" disabled={loading || (schemaCheck?.dataset === dataset && schemaCheck.missing.length > 0)} className="scan-btn">
//               {loading && <span className="spinner" aria-hidden="true" />}
//               {loading ? 'Analyzing logs...' : 'Run threat scan'}
//             </button>
//           </form>

//           {loading && (
//             <div className="progress" aria-live="polite">
//               <div className="progress-track">
//                 <span className="progress-fill is-indeterminate" />
//               </div>
//               <div className="progress-label">
//                 <span>Uploading CSV and analyzing logs…</span>
//               </div>
//             </div>
//           )}

//           {error && (
//             <div className="alert-error" role="alert">
//               <strong>Error:</strong> {error}
//             </div>
//           )}

//           <div className="panel-foot">
//             <span>Endpoint</span>
//             <span>{API_HOST}</span>
//           </div>
//         </section>

//         {/* RIGHT: SUMMARY + TABS */}
//         <div className="results">
//           {result && (
//             <>
//               <div className="stats">
//                 <div className="stat">
//                   <div>
//                     <p className="stat-label">Total flow records</p>
//                     <p className="stat-value">{num(result.summary.total_records)}</p>
//                   </div>
//                 </div>
//                 <div className="stat stat--green">
//                   <div>
//                     <p className="stat-label">Normal traffic</p>
//                     <p className="stat-value">{num(result.summary.normal_traffic)}</p>
//                   </div>
//                 </div>
//                 <div className="stat stat--magenta">
//                   <div>
//                     <p className="stat-label">Threats flagged</p>
//                     <p className="stat-value">{num(result.summary.detected_threats)}</p>
//                   </div>
//                   <div
//                     className="ring"
//                     style={{ '--pct': threatRate }}
//                     role="img"
//                     aria-label={`${threatRate.toFixed(1)} percent of records flagged`}
//                   >
//                     <span className="ring-text">{threatRate.toFixed(1)}%</span>
//                   </div>
//                 </div>
//                 {result.summary.elapsed_seconds != null && (
//                   <div className="stat stat--amber">
//                     <div>
//                       <p className="stat-label">Scan time</p>
//                       <p className="stat-value">{result.summary.elapsed_seconds}s</p>
//                     </div>
//                   </div>
//                 )}
//               </div>
//               {lastRun && (
//                 <div className="run-info">
//                   <span className="tag">{DATASET_SHORT[lastRun.dataset]}</span>
//                   <span className="tag">{MODEL_SHORT[lastRun.model]}</span>
//                   <span className="tag">{lastRun.fileName}</span>
//                   {lastRun.scanId && <span className="tag">Scan #{lastRun.scanId}</span>}
//                   <button type="button" className="btn-ghost btn-ghost--accent" onClick={exportFullScanCsv}>Export full scan CSV</button>
//                 </div>
//               )}
//             </>
//           )}

//           <div className="pipeline-strip" aria-label="Detection workflow">
//             <span>CSV ingestion</span><i>›</i><span>Validation &amp; cleaning</span><i>›</i>
//             <span>Event encoding / TF-IDF</span><i>›</i><span>Basepoint similarity</span><i>›</i>
//             <span>ANN + ML</span><i>›</i><span>SIEM alerts</span>
//           </div>
//           <section className={`panel feed ${loading ? 'is-scanning' : ''}`}>
//             <div className="tabs" role="tablist" aria-label="Dashboard views">
//               {TABS.map(([key, label]) => (
//                 <button
//                   key={key}
//                   type="button"
//                   role="tab"
//                   id={`tab-${key}`}
//                   aria-selected={tab === key}
//                   aria-controls={`panel-${key}`}
//                   className="tab"
//                   onClick={() => setTab(key)}
//                 >
//                   {label}
//                 </button>
//               ))}
//             </div>

//             {/* ---------- THREAT FEED ---------- */}
//             {tab === 'feed' && (
//               <div role="tabpanel" id="panel-feed" aria-labelledby="tab-feed">
//                 {!result ? (
//                   <div className="empty">
//                     <strong>{loading ? 'Analyzing your logs...' : 'No scan yet'}</strong>
//                     <span>
//                       {loading
//                         ? 'Detected threats will appear here as soon as the scan finishes.'
//                         : 'Choose a dataset and model, upload a CSV log, then run the threat scan.'}
//                     </span>
//                   </div>
//                 ) : threats.length === 0 ? (
//                   <div className="empty empty--safe">
//                     <strong>No threats detected</strong>
//                     <span>Zero malicious anomalies were found in this batch.</span>
//                   </div>
//                 ) : (
//                   <>
//                     {truncated && (
//                       <div className="banner" role="note">
//                         Showing the {num(result.summary.threats_returned)} highest-scoring threats out of{' '}
//                         {num(result.summary.detected_threats)}. Threat-only exports use the returned rows;
//                         the full scan export includes every row with its prediction.
//                       </div>
//                     )}
//                     <div className="toolbar">
//                       <div className="toolbar-actions">
//                         <span className="tag tag-hot">{num(sortedThreats.length)} flagged</span>
//                         <input
//                           type="text"
//                           className="search-input"
//                           placeholder="Filter threats..."
//                           aria-label="Filter threats"
//                           value={searchTerm}
//                           onChange={(e) => {
//                             setSearchTerm(e.target.value);
//                             setPage(1);
//                           }}
//                         />
//                         {hasMeta && analytics && (
//                           <div className="seg-group" role="group" aria-label="Filter by severity">
//                             {['all', 'high', 'medium', 'low'].map((level) => (
//                               <button
//                                 key={level}
//                                 type="button"
//                                 className={`seg seg--${level} ${sevFilter === level ? 'is-active' : ''}`}
//                                 aria-pressed={sevFilter === level}
//                                 onClick={() => {
//                                   setSevFilter(level);
//                                   setPage(1);
//                                 }}
//                               >
//                                 {level === 'all' ? 'All' : level}
//                                 <span className="seg-count">
//                                   {level === 'all' ? num(threats.length) : num(analytics.sev[level])}
//                                 </span>
//                               </button>
//                             ))}
//                           </div>
//                         )}
//                       </div>
//                       <div className="toolbar-actions">
//                         <div className="menu-wrap">
//                           <button
//                             type="button"
//                             className="btn-ghost"
//                             aria-expanded={showColMenu}
//                             onClick={() => setShowColMenu((s) => !s)}
//                           >
//                             Columns ({shownCols.length})
//                           </button>
//                           {showColMenu && (
//                             <>
//                               <div className="menu-scrim" onClick={() => setShowColMenu(false)} />
//                               <div className="menu" role="group" aria-label="Choose columns">
//                                 {allCols.map((c) => (
//                                   <label key={c} className="menu-item">
//                                     <input type="checkbox" checked={shownCols.includes(c)} onChange={() => toggleCol(c)} />
//                                     <span>{c}</span>
//                                   </label>
//                                 ))}
//                               </div>
//                             </>
//                           )}
//                         </div>
//                         <button type="button" className="btn-ghost" onClick={exportCsv}>Export CSV</button>
//                         <button type="button" className="btn-ghost" onClick={exportJson}>Export threats JSON</button>
//                       </div>
//                     </div>

//                     {sortedThreats.length === 0 ? (
//                       <div className="empty">
//                         <strong>No matches</strong>
//                         <span>No threats match your filter. Try a different keyword.</span>
//                       </div>
//                     ) : (
//                       <>
//                         <div className="feed-scroll">
//                           <table className="threat-table">
//                             <thead>
//                               <tr>
//                                 <SortHeader k="@row" label="Row" {...sortProps} />
//                                 {hasMeta ? <SortHeader k="@severity" label="Severity" {...sortProps} /> : <th>Status</th>}
//                                 {hasMeta && <SortHeader k="@score" label="Score" {...sortProps} />}
//                                 {shownCols.map((c) => (
//                                   <SortHeader key={c} k={c} label={c} {...sortProps} />
//                                 ))}
//                                 <th className="col-action">Action</th>
//                               </tr>
//                             </thead>
//                             <tbody>
//                               {pageRows.map((t) => (
//                                 <tr
//                                   key={t.id}
//                                   className="threat-row"
//                                   tabIndex={0}
//                                   onClick={() => setSelectedThreat(t)}
//                                   onKeyDown={(e) => handleRowKey(e, t)}
//                                 >
//                                   <td className="col-index">#{t.meta?.row ?? (t.id + 1)}</td>
//                                   <td><SeverityBadge severity={t.meta?.severity} /></td>
//                                   {hasMeta && (
//                                     <td className="col-score">
//                                       <span className="score">
//                                         <span className="score-bar"><i style={{ width: `${Math.round(t.meta.score * 100)}%` }} /></span>
//                                         {t.meta.score.toFixed(3)}
//                                       </span>
//                                     </td>
//                                   )}
//                                   {shownCols.map((c) => (
//                                     <td key={c} className="col-attr" data-label={c} title={`${c}: ${t.data[c]}`}>
//                                       {t.data[c] === null ? 'null' : String(t.data[c])}
//                                     </td>
//                                   ))}
//                                   <td className="col-action">
//                                     <button
//                                       type="button"
//                                       className="btn-ghost"
//                                       onClick={(e) => {
//                                         e.stopPropagation();
//                                         setSelectedThreat(t);
//                                       }}
//                                     >
//                                       Inspect
//                                     </button>
//                                   </td>
//                                 </tr>
//                               ))}
//                             </tbody>
//                           </table>
//                         </div>

//                         <div className="pager">
//                           <span>
//                             {num(rangeStart)}-{num(rangeEnd)} of {num(sortedThreats.length)}
//                           </span>
//                           <div className="pager-controls">
//                             <label htmlFor="page-size">Rows per page</label>
//                             <select
//                               id="page-size"
//                               className="field-input select-sm"
//                               value={pageSize}
//                               onChange={(e) => {
//                                 setPageSize(Number(e.target.value));
//                                 setPage(1);
//                               }}
//                             >
//                               {PAGE_SIZES.map((s) => (
//                                 <option key={s} value={s}>{s}</option>
//                               ))}
//                             </select>
//                             <button type="button" className="btn-ghost" disabled={safePage <= 1} onClick={() => setPage(safePage - 1)}>
//                               Previous
//                             </button>
//                             <span>Page {safePage} of {pageCount}</span>
//                             <button type="button" className="btn-ghost" disabled={safePage >= pageCount} onClick={() => setPage(safePage + 1)}>
//                               Next
//                             </button>
//                           </div>
//                         </div>
//                       </>
//                     )}
//                   </>
//                 )}
//               </div>
//             )}

//             {/* ---------- ANALYTICS ---------- */}
//             {tab === 'analytics' && (
//               <div role="tabpanel" id="panel-analytics" aria-labelledby="tab-analytics">
//                 {!result ? (
//                   <div className="empty">
//                     <strong>No data to chart</strong>
//                     <span>Run a threat scan to see charts and evaluation metrics.</span>
//                   </div>
//                 ) : (
//                   <div className="analytics">
//                     {truncated && (
//                       <div className="banner card--wide" role="note">
//                         Severity totals and the donut cover all {num(result.summary.detected_threats)} threats.
//                         The value and time charts use the {num(result.summary.threats_returned)} highest-scoring ones.
//                       </div>
//                     )}
//                     <div className="card">
//                       <h3 className="card-title">Normal vs threat traffic</h3>
//                       <div className="donut-wrap">
//                         <div className="donut" style={{ '--p': threatRate }} role="img" aria-label={`${threatRate.toFixed(1)} percent flagged`}>
//                           <div className="donut-center">
//                             <strong>{threatRate.toFixed(1)}%</strong>
//                             <span>flagged</span>
//                           </div>
//                         </div>
//                         <ul className="legend">
//                           <li><i className="dot dot--threat" />Threats: {num(result.summary.detected_threats)}</li>
//                           <li><i className="dot dot--normal" />Normal: {num(result.summary.normal_traffic)}</li>
//                         </ul>
//                       </div>
//                     </div>

//                     {analytics && analytics.hasSev && sevTotals && (
//                       <div className="card">
//                         <h3 className="card-title">Threats by severity</h3>
//                         <BarList
//                           items={[
//                             { label: 'High', value: sevTotals.high, color: 'var(--red)' },
//                             { label: 'Medium', value: sevTotals.medium, color: 'var(--amber)' },
//                             { label: 'Low', value: sevTotals.low, color: 'var(--cyan)' },
//                           ]}
//                         />
//                       </div>
//                     )}

//                     {catCols.length > 0 && (
//                       <div className="card">
//                         <div className="card-head">
//                           <h3 className="card-title">Most common values</h3>
//                           <select
//                             className="field-input select-sm"
//                             aria-label="Column to summarize"
//                             value={activeCat || ''}
//                             onChange={(e) => setCatCol(e.target.value)}
//                           >
//                             {catCols.map((c) => (
//                               <option key={c} value={c}>{c}</option>
//                             ))}
//                           </select>
//                         </div>
//                         <BarList items={topList} />
//                       </div>
//                     )}

//                     {analytics && analytics.timeline && (
//                       <div className="card card--wide">
//                         <h3 className="card-title">Threats over time ({analytics.timeline.col})</h3>
//                         <div className="timeline" role="img" aria-label="Threat count over time">
//                           {analytics.timeline.counts.map((c, i) => (
//                             <span
//                               key={i}
//                               title={`${c} threats`}
//                               style={{ height: `${(c / Math.max(1, ...analytics.timeline.counts)) * 100}%` }}
//                             />
//                           ))}
//                         </div>
//                         <div className="timeline-axis">
//                           <span>{new Date(analytics.timeline.min).toLocaleString()}</span>
//                           <span>{new Date(analytics.timeline.max).toLocaleString()}</span>
//                         </div>
//                       </div>
//                     )}

//                     <div className="card card--wide">
//                       <h3 className="card-title">Evaluation metrics (labelled CSV only)</h3>
//                       {result.metrics ? (
//                         <MetricsPanel metrics={result.metrics} />
//                       ) : (
//                         <p className="note">
//                           Include a ground-truth label/class column in the test CSV to calculate accuracy, precision, recall, F1, FPR and the confusion matrix.
//                         </p>
//                       )}
//                     </div>
//                   </div>
//                 )}
//               </div>
//             )}

//             {/* ---------- MODEL COMPARISON ---------- */}
//             {tab === 'compare' && (
//               <div role="tabpanel" id="panel-compare" aria-labelledby="tab-compare">
//                 <div className="toolbar">
//                   <p className="note note--flush">
//                     Runs your uploaded CSV through all eight models on {DATASET_SHORT[dataset]}.
//                     Large files can take a few minutes.
//                   </p>
//                   <button type="button" className="scan-btn scan-btn--inline" disabled={comparing || loading} onClick={handleCompare}>
//                     {comparing && <span className="spinner" aria-hidden="true" />}
//                     {comparing ? 'Comparing models...' : 'Compare all models'}
//                   </button>
//                 </div>
//                 {compareError && (
//                   <div className="alert-error" role="alert">
//                     <strong>Error:</strong> {compareError}
//                   </div>
//                 )}
//                 {compareResult ? (
//                   <CompareTable data={compareResult} />
//                 ) : (
//                   !compareError && (
//                     <div className="empty">
//                       <strong>{comparing ? 'Running every model...' : 'No comparison yet'}</strong>
//                       <span>
//                         {comparing
//                           ? 'Results appear here when all models have finished.'
//                           : 'Upload a CSV, choose a dataset, then compare all models to see where they agree.'}
//                       </span>
//                     </div>
//                   )
//                 )}
//               </div>
//             )}

//             {/* ---------- ARCHITECTURE MAPPING AND PROJECT CONTRIBUTIONS ---------- */}
//             {tab === 'architecture' && (
//               <div role="tabpanel" id="panel-architecture" aria-labelledby="tab-architecture" className="architecture-view">
//                 <div className="architecture-heading">
//                   <span className="tag">FINAL IMPLEMENTED ARCHITECTURE</span>
//                   <h2>AI-SIEM processing pipeline</h2>
//                   <p className="note">This view maps the running application to the base research workflow and separates the new implementation contributions.</p>
//                 </div>
//                 <div className="architecture-flow">
//                   <article className="architecture-stage">
//                     <span className="stage-number">01</span><h3>Data ingestion</h3>
//                     <p>CSV upload · dataset selection · header/schema validation · dataset preview</p>
//                     <span className="stage-output">Output: validated flow records</span>
//                   </article>
//                   <div className="architecture-arrow">↓</div>
//                   <article className="architecture-stage">
//                     <span className="stage-number">02</span><h3>Event preprocessing &amp; profiling</h3>
//                     <p>Missing/infinite value cleaning → fitted EventEncoder → stored TF-IDF vectorizer → cosine similarity with stored basepoint → scaler and clipping</p>
//                     <span className="stage-output">Output: model-compatible event-profile feature vector</span>
//                   </article>
//                   <div className="architecture-arrow">↓</div>
//                   <article className="architecture-stage architecture-stage--models">
//                     <span className="stage-number">03</span><h3>AI learning / inference engine</h3>
//                     <div className="architecture-models">
//                       <span>FCNN</span><span>1D-CNN</span><span>LSTM</span><span>Random Forest</span><span>Decision Tree</span><span>SVM</span><span>KNN</span><span>Naive Bayes</span>
//                     </div>
//                     <span className="stage-output">Output: class prediction + model score</span>
//                   </article>
//                   <div className="architecture-arrow">↓</div>
//                   <article className="architecture-stage">
//                     <span className="stage-number">04</span><h3>Detection &amp; evaluation</h3>
//                     <p>Normal/Attack result · severity band · confusion matrix · Accuracy · Precision · Recall/TPR · FPR · Specificity · F1 · MCC · ROC-AUC / PR-AUC (when valid)</p>
//                     <span className="stage-output">Output: detection result and measurable evaluation</span>
//                   </article>
//                   <div className="architecture-arrow">↓</div>
//                   <article className="architecture-stage architecture-stage--enhanced">
//                     <span className="stage-number">05</span><h3>Enhanced SIEM operations</h3>
//                     <p>Multi-model consensus · disagreement review · source/destination alert correlation · batch drift screening · persistent SQLite alert queue · status updates · scan history · complete CSV export</p>
//                     <span className="stage-output">Output: analyst-ready threat monitoring</span>
//                   </article>
//                 </div>

//                 <div className="architecture-section">
//                   <h3 className="card-title">Mapping to the base research paper</h3>
//                   <div className="table-wrap">
//                     <table className="data-table">
//                       <thead><tr><th>Research paper phase</th><th>Corresponding project module</th><th>Implementation detail</th></tr></thead>
//                       <tbody>
//                         <tr><td>Collected security events</td><td>CSV ingestion</td><td>Dataset selection, upload, inspection and schema validation</td></tr>
//                         <tr><td>Data parsing / preprocessing</td><td>EventEncoder + cleaning</td><td>Fitted numerical bins, categorical tokens and missing-value handling</td></tr>
//                         <tr><td>TF-IDF normalization</td><td>Stored vectorizer</td><td>Transforms event-token documents using the fitted vectorizer</td></tr>
//                         <tr><td>Event profile / basepoints</td><td>Cosine similarity + scaler</td><td>Compares each vector to stored reference basepoints and prepares model features</td></tr>
//                         <tr><td>ANN learning engine</td><td>FCNN / CNN / LSTM</td><td>Loads saved Keras models for inference</td></tr>
//                         <tr><td>Conventional ML evaluation</td><td>RF / DT / SVM / KNN / NB</td><td>Runs the stored classifiers on the same prepared feature matrix</td></tr>
//                         <tr><td>Real-time threat detection / dashboard</td><td>CSV scan + React SIEM</td><td>Batch-based CSV inference, alerts, analytics and investigation</td></tr>
//                       </tbody>
//                     </table>
//                   </div>
//                   <div className="architecture-caveat">
//                     <strong>Research fidelity note:</strong> The supplied model artifacts use a fitted row-wise event encoder, TF-IDF vectorizer, basepoint similarity and scaler. The paper also describes grouping concurrent events by source/destination using sliding time windows before TF-IDF. That sliding-window aggregation is not inserted into this inference path because it would change the saved models' input distribution and shape. A strict reproduction would require rebuilding the training data and retraining all affected models with the windowed profiles.
//                   </div>
//                 </div>

//                 <div className="architecture-section">
//                   <h3 className="card-title">Our contribution / improvement over the base paper</h3>
//                   <p className="note">The base paper already proposes FCNN, CNN, LSTM and compares conventional ML classifiers. We therefore present the following system-level extensions as our contributions, not the existence of multiple models itself.</p>
//                   <div className="contribution-grid">
//                     <article className="contribution-card"><span>CONTRIBUTION 01</span><h4>Consensus &amp; disagreement analysis</h4><p>Combines predictions from all models that ran successfully, reports majority decisions, identifies tied votes and exposes non-unanimous records for analyst review.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 02</span><h4>False-alarm-aware evaluation</h4><p>Extends evaluation with FPR, TPR, specificity, balanced accuracy, MCC, ROC-AUC and PR-AUC when ground-truth labels and usable scores are present.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 03</span><h4>Persistent alert investigation</h4><p>Stores scan summaries and threat alerts in SQLite and supports New, Reviewed and Resolved workflows across page refreshes.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 04</span><h4>Dataset transparency &amp; export</h4><p>Profiles incoming CSV files before scanning, previews records and exports the complete input dataset with each row's prediction and model score.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 05</span><h4>Cross-record alert correlation</h4><p>Enriches suspicious rows with counts of other alerts sharing source or destination addresses when those columns exist.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 06</span><h4>Batch feature-drift screening</h4><p>Compares numeric feature means with the last successful scan for the same dataset and flags potential distribution shifts for review.</p></article>
//                   </div>
//                 </div>
//               </div>
//             )}

//             {/* ---------- PERSISTENT ALERT QUEUE ---------- */}
//             {tab === 'alerts' && (
//               <div role="tabpanel" id="panel-alerts" aria-labelledby="tab-alerts">
//                 <div className="toolbar alert-toolbar">
//                   <div>
//                     <h3 className="card-title">Persistent alert queue</h3>
//                     <p className="note note--flush">Alerts are stored by the backend in SQLite and remain after a browser refresh.</p>
//                   </div>
//                   <div className="toolbar-actions">
//                     <select className="field-input select-sm" value={alertStatusFilter} onChange={(event) => setAlertStatusFilter(event.target.value)} aria-label="Filter alert status">
//                       <option value="all">All statuses</option><option value="new">New</option><option value="reviewed">Reviewed</option><option value="resolved">Resolved</option>
//                     </select>
//                     <button type="button" className="btn-ghost" onClick={refreshAlerts} disabled={alertsLoading}>{alertsLoading ? 'Refreshing…' : 'Refresh alerts'}</button>
//                   </div>
//                 </div>
//                 <AlertsTable
//                   alerts={alerts.filter((alert) => alertStatusFilter === 'all' || alert.status === alertStatusFilter)}
//                   onStatusChange={handleAlertStatus}
//                   statusBusyId={statusBusyId}
//                   onInspect={(alert) => setSelectedThreat({
//                     id: alert.row_number - 1,
//                     data: alert.record,
//                     meta: {
//                       ...alert.meta,
//                       alert_id: alert.id,
//                       status: alert.status,
//                       row: alert.row_number,
//                       score: alert.model_score,
//                       severity: alert.severity,
//                       similarity_to_normal: alert.similarity_to_normal,
//                       similarity_to_reference: alert.similarity_to_normal,
//                     },
//                   })}
//                 />
//               </div>
//             )}

//             {/* ---------- PERSISTENT HISTORY ---------- */}
//             {tab === 'history' && (
//               <div role="tabpanel" id="panel-history" aria-labelledby="tab-history">
//                 {history.length === 0 ? (
//                   <div className="empty">
//                     <strong>No scans yet</strong>
//                     <span>Completed scans are stored in the backend database and remain available after refresh.</span>
//                   </div>
//                 ) : (
//                   <>
//                     <div className="toolbar">
//                       <p className="note note--flush">Persistent scan summaries. Detailed CSV records remain on your device unless exported.</p>
//                       <button type="button" className="btn-ghost" onClick={handleClearHistory}>Clear history &amp; alerts</button>
//                     </div>
//                     <HistoryTable history={history} />
//                   </>
//                 )}
//               </div>
//             )}
//           </section>
//         </div>
//       </main>

//       {/* INSPECT MODAL */}
//       {selectedThreat && (
//         <div className="modal-backdrop" onClick={() => setSelectedThreat(null)}>
//           <div
//             className="modal"
//             role="dialog"
//             aria-modal="true"
//             aria-labelledby="inspector-title"
//             onClick={(e) => e.stopPropagation()}
//           >
//             <div className="modal-head">
//               <h3 className="panel-title" id="inspector-title">Network flow inspector</h3>
//               <button type="button" className="modal-close" aria-label="Close inspector" onClick={() => setSelectedThreat(null)}>
//                 &times;
//               </button>
//             </div>

//             <div className="modal-body">
//               {selectedThreat.meta && (
//                 <>
//                   <div className="inspect-summary">
//                     <SeverityBadge severity={selectedThreat.meta.severity} />
//                     <span>Model score <strong>{selectedThreat.meta.score.toFixed(3)}</strong></span>
//                     <span>Similarity to reference profile <strong>{(selectedThreat.meta.similarity_to_reference ?? selectedThreat.meta.similarity_to_normal).toFixed(3)}</strong></span>
//                     <span>CSV row <strong>{num(selectedThreat.meta.row)}</strong></span>
//                     {selectedThreat.meta.alert_id && <span>Alert ID <strong>#{selectedThreat.meta.alert_id}</strong></span>}
//                     {selectedThreat.meta.status && <span>Status <strong>{selectedThreat.meta.status}</strong></span>}
//                   </div>
//                   {(selectedThreat.meta.source_ip || selectedThreat.meta.destination_ip) && (
//                     <div className="inspect-correlation">
//                       <h4>Related traffic context</h4>
//                       <p>Source: <strong>{selectedThreat.meta.source_ip || 'Not present'}</strong> · Destination: <strong>{selectedThreat.meta.destination_ip || 'Not present'}</strong></p>
//                       <p>Threat records sharing source: <strong>{num(selectedThreat.meta.related_source_alerts || 0)}</strong> · sharing destination: <strong>{num(selectedThreat.meta.related_destination_alerts || 0)}</strong></p>
//                       <p className="note">This is post-detection correlation across the uploaded CSV, not proof that the IP is malicious.</p>
//                     </div>
//                   )}
//                   {selectedThreat.meta.unusual_events.length > 0 && (
//                     <div className="inspect-events">
//                       <h4>Most unusual events compared with normal traffic</h4>
//                       <div className="chips">
//                         {selectedThreat.meta.unusual_events.map((ev) => (
//                           <span className="chip" key={ev}>
//                             <span className="chip-val">{ev}</span>
//                           </span>
//                         ))}
//                       </div>
//                       <p>
//                         These vectorized event features are greater than the stored reference basepoint.
//                         They describe differences from the reference profile, not the model&apos;s internal reasoning.
//                       </p>
//                     </div>
//                   )}
//                 </>
//               )}
//               {Object.entries(selectedThreat.data).map(([key, val]) => (
//                 <div key={key} className="kv-row">
//                   <span className="kv-key">{key}</span>
//                   <span className="kv-val">{val !== null ? String(val) : 'null'}</span>
//                 </div>
//               ))}
//             </div>

//             <div className="modal-foot modal-foot--actions">
//               {selectedThreat.meta?.alert_id && (
//                 <>
//                   <button type="button" className="btn-ghost" disabled={statusBusyId === selectedThreat.meta.alert_id} onClick={() => handleAlertStatus(selectedThreat.meta.alert_id, 'reviewed')}>Mark reviewed</button>
//                   <button type="button" className="btn-ghost" disabled={statusBusyId === selectedThreat.meta.alert_id} onClick={() => handleAlertStatus(selectedThreat.meta.alert_id, 'resolved')}>Resolve alert</button>
//                 </>
//               )}
//               <button type="button" className="scan-btn" onClick={() => setSelectedThreat(null)}>Close inspector</button>
//             </div>
//           </div>
//         </div>
//       )}
//     </div>
//   );
// }




// //////NEW LAYOUT DESIGN
// import React, { useState, useMemo, useEffect, useCallback } from 'react';
// import { createPortal } from 'react-dom';
// import axios from 'axios';
// import './App1.css';

// // Always use the local FastAPI backend during `npm run dev`.
// // In a production build, use VITE_API_URL; otherwise fall back to the deployed API.
// const API_URL = (
//   import.meta.env.DEV
//     ? 'http://127.0.0.1:8000'
//     : (import.meta.env.VITE_API_URL || 'https://cybersecurity-ann-api.onrender.com')
// ).trim().replace(/\/+$/, '');

// // Visible in the browser console so you can confirm the exact target being called.
// console.info('[AI-SIEM] API base URL:', API_URL);

// const API_HOST = API_URL.replace(/^https?:\/\//, '');
// const API_URL_MISSING = import.meta.env.PROD && !/^https:\/\//i.test(API_URL);
// const MAX_UPLOAD_MB = Number(import.meta.env.VITE_MAX_UPLOAD_MB || 30);
// const PAGE_SIZES = [10, 25, 50, 100];
// const SEV_RANK = { high: 3, medium: 2, low: 1 };

// const DATASETS = [
//   { value: 'cicids2017', label: 'CICIDS2017 (Network Flows)' },
//   { value: 'nsl_kdd', label: 'NSL-KDD (Signatures)' },
//   { value: 'unsw_nb15', label: 'UNSW-NB15 (Modern Threats)' },
// ];

// const MODELS = [
//   { value: 'fcnn', label: 'FCNN (Deep Neural Net)' },
//   { value: 'cnn', label: '1D-CNN (Spatial Extraction)' },
//   { value: 'lstm', label: 'LSTM (Temporal Sequence)' },
//   { value: 'random_forest', label: 'Random Forest' },
//   { value: 'decision_tree', label: 'Decision Tree' },
//   { value: 'svm', label: 'Support Vector Machine' },
//   { value: 'knn', label: 'K-Nearest Neighbors' },
//   { value: 'naive_bayes', label: 'Naive Bayes' },
// ];

// const DATASET_SHORT = { cicids2017: 'CICIDS2017', nsl_kdd: 'NSL-KDD', unsw_nb15: 'UNSW-NB15' };
// const MODEL_SHORT = {
//   fcnn: 'FCNN', cnn: '1D-CNN', lstm: 'LSTM', random_forest: 'Random Forest',
//   decision_tree: 'Decision Tree', svm: 'SVM', knn: 'KNN', naive_bayes: 'Naive Bayes',
// };
// const TABS = [
//   ['feed', 'Threat feed'],
//   ['analytics', 'Analytics'],
//   ['compare', 'Model comparison'],
//   ['architecture', 'Architecture & contributions'],
//   ['alerts', 'Alert queue'],
//   ['history', 'Scan history'],
// ];

// /* ---------- helpers ---------- */
// const num = (n) => Number(n ?? 0).toLocaleString();

// const formatBytes = (b) =>
//   b < 1024 * 1024 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1024 / 1024).toFixed(1)} MB`;

// const isNil = (v) => v === null || v === undefined || v === '';

// function compareValues(a, b) {
//   if (isNil(a) || isNil(b)) return isNil(a) === isNil(b) ? 0 : isNil(a) ? -1 : 1;
//   const x = Number(a);
//   const y = Number(b);
//   if (!Number.isNaN(x) && !Number.isNaN(y)) return x - y;
//   return String(a).localeCompare(String(b));
// }

// function csvCell(v) {
//   if (v === null || v === undefined) return '';
//   let s = String(v);
//   // Log text can be attacker-controlled: stop spreadsheets from running it as a formula
//   if (typeof v === 'string' && /^[=+\-@]/.test(v) && Number.isNaN(Number(v))) s = `'${s}`;
//   return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
// }

// function downloadText(filename, text, mime) {
//   const url = URL.createObjectURL(new Blob([text], { type: mime }));
//   const a = document.createElement('a');
//   a.href = url;
//   a.download = filename;
//   document.body.appendChild(a);
//   a.click();
//   a.remove();
//   URL.revokeObjectURL(url);
// }

// function toTimestamp(v) {
//   if (isNil(v)) return NaN;
//   if (typeof v === 'number') return v >= 1e11 ? v : v >= 1e9 ? v * 1000 : NaN; // epoch ms / s
//   return Date.parse(String(v));
// }

// function buildTimeline(threats, cols, bins = 24) {
//   for (const col of cols.filter((c) => /time|date|stamp/i.test(c))) {
//     const stamps = [];
//     for (const t of threats) {
//       const ts = toTimestamp(t.data[col]);
//       if (!Number.isNaN(ts)) stamps.push(ts);
//     }
//     if (stamps.length < 2 || stamps.length < threats.length * 0.8) continue;
//     let min = Infinity;
//     let max = -Infinity;
//     for (const ts of stamps) {
//       if (ts < min) min = ts;
//       if (ts > max) max = ts;
//     }
//     if (min === max) continue;
//     const counts = new Array(bins).fill(0);
//     for (const ts of stamps) {
//       counts[Math.min(bins - 1, Math.floor(((ts - min) / (max - min)) * bins))] += 1;
//     }
//     return { col, min, max, counts };
//   }
//   return null;
// }

// function findCategoricalCols(threats, cols) {
//   const sample = threats.slice(0, 5000);
//   return cols.filter((c) => {
//     if (c === 'predicted_status') return false;
//     const seen = new Set();
//     for (const t of sample) seen.add(String(t.data[c]));
//     if (sample.length > 1 && seen.size < 2) return false; // a constant column says nothing
//     if (sample.length >= 3 && seen.size === sample.length) return false; // looks like an ID
//     return seen.size <= 25 || seen.size <= sample.length * 0.5; // includes repeated ports and IPs
//   });
// }

// function parseCsvLine(line) {
//   const out = [];
//   let cur = '';
//   let quoted = false;
//   for (let i = 0; i < line.length; i += 1) {
//     const ch = line[i];
//     if (quoted) {
//       if (ch === '"') {
//         if (line[i + 1] === '"') {
//           cur += '"';
//           i += 1;
//         } else quoted = false;
//       } else cur += ch;
//     } else if (ch === '"') quoted = true;
//     else if (ch === ',') {
//       out.push(cur);
//       cur = '';
//     } else cur += ch;
//   }
//   out.push(cur);
//   return out;
// }

// // Parse a full CSV document, including commas/newlines inside quoted cells.
// // This is used only when the user explicitly exports the complete scan result.
// function parseCsvDocument(text) {
//   const rows = [];
//   let row = [];
//   let field = '';
//   let quoted = false;
//   const source = String(text).replace(/^\uFEFF/, '');
//   for (let i = 0; i < source.length; i += 1) {
//     const ch = source[i];
//     if (quoted) {
//       if (ch === '"' && source[i + 1] === '"') {
//         field += '"';
//         i += 1;
//       } else if (ch === '"') quoted = false;
//       else field += ch;
//     } else if (ch === '"') quoted = true;
//     else if (ch === ',') {
//       row.push(field);
//       field = '';
//     } else if (ch === '\n') {
//       row.push(field.replace(/\r$/, ''));
//       if (row.some((value) => value !== '')) rows.push(row);
//       row = [];
//       field = '';
//     } else field += ch;
//   }
//   row.push(field.replace(/\r$/, ''));
//   if (row.some((value) => value !== '')) rows.push(row);
//   return rows;
// }

// async function readCsvHeader(file) {
//   const text = await file.slice(0, 256 * 1024).text();
//   return parseCsvLine(text.replace(/^\uFEFF/, '').split(/\r?\n/)[0]).map((c) => c.trim());
// }

// function errorMessage(err) {
//   const detail = err.response?.data?.detail;
//   if (typeof detail === 'string') return detail;
//   if (err.response?.status === 413) return 'The file is too large for the server.';
//   if (err.response) return 'The server rejected this request. Check the dataset, model and CSV file.';
//   if (err.code === 'ECONNABORTED') return 'The request timed out. The server may be starting up, so try again in a minute.';
//   return `Could not reach the backend at ${API_HOST}. If it is on a free plan it may still be waking up, so wait a minute and retry.`;
// }

// function topCounts(threats, col, n = 8) {
//   const m = new Map();
//   threats.forEach((t) => {
//     const k = String(t.data[col]);
//     m.set(k, (m.get(k) || 0) + 1);
//   });
//   return [...m.entries()]
//     .sort((a, b) => b[1] - a[1])
//     .slice(0, n)
//     .map(([label, value]) => ({ label, value }));
// }

// /* ---------- small presentational pieces ---------- */
// function SeverityBadge({ severity }) {
//   if (!severity) return <span className="badge-threat">Threat detected</span>;
//   return <span className={`sev sev--${severity}`}>{severity}</span>;
// }

// function SortHeader({ k, label, sortKey, sortDir, onSort }) {
//   const active = sortKey === k;
//   return (
//     <th aria-sort={active ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}>
//       <button type="button" className="th-btn" onClick={() => onSort(k)}>
//         <span>{label}</span>
//         <span className="th-arrow" aria-hidden="true">
//           {active ? (sortDir === 'asc' ? '▲' : '▼') : '↕'}
//         </span>
//       </button>
//     </th>
//   );
// }

// function BarList({ items }) {
//   const max = Math.max(1, ...items.map((i) => i.value));
//   return (
//     <ul className="bars">
//       {items.map((i) => (
//         <li key={i.label}>
//           <span className="bar-label" title={i.label}>{i.label}</span>
//           <span className="bar-track">
//             <span
//               className="bar-fill"
//               style={{ width: `${(i.value / max) * 100}%`, ...(i.color ? { '--bar': i.color } : {}) }}
//             />
//           </span>
//           <span className="bar-value">{num(i.value)}</span>
//         </li>
//       ))}
//     </ul>
//   );
// }

// function MetricsPanel({ metrics }) {
//   const pct = (value) => (value == null ? 'N/A' : `${(Number(value) * 100).toFixed(2)}%`);
//   const cm = metrics.confusion_matrix || { tn: 0, fp: 0, fn: 0, tp: 0 };
//   const values = [
//     ['Accuracy', metrics.accuracy],
//     ['Precision', metrics.precision],
//     ['Recall / TPR', metrics.tpr ?? metrics.recall],
//     ['F1 score', metrics.f1],
//     ['False positive rate', metrics.fpr],
//     ['Specificity', metrics.specificity],
//     ['Balanced accuracy', metrics.balanced_accuracy],
//     ['ROC-AUC', metrics.roc_auc],
//     ['PR-AUC', metrics.pr_auc],
//     ['MCC', metrics.mcc],
//   ];
//   return (
//     <>
//       <div className="metric-grid">
//         {values.map(([label, value]) => (
//           <div className="metric" key={label}>
//             <span className="metric-label">{label}</span>
//             <strong className="metric-value">{label === 'MCC' && value != null ? Number(value).toFixed(3) : pct(value)}</strong>
//           </div>
//         ))}
//       </div>
//       <div className="cm" role="group" aria-label="Confusion matrix">
//         <span />
//         <span className="cm-head">Predicted normal</span>
//         <span className="cm-head">Predicted attack</span>
//         <span className="cm-head">Actual normal</span>
//         <span className="cm-cell cm-cell--ok">{num(cm.tn)}<small>true negatives</small></span>
//         <span className="cm-cell cm-cell--bad">{num(cm.fp)}<small>false alarms</small></span>
//         <span className="cm-head">Actual attack</span>
//         <span className="cm-cell cm-cell--bad">{num(cm.fn)}<small>missed attacks</small></span>
//         <span className="cm-cell cm-cell--ok">{num(cm.tp)}<small>true positives</small></span>
//       </div>
//       <p className="note">
//         Calculated on {num(metrics.labelled_records)} labelled rows using the &quot;{metrics.label_column}&quot; column.
//         ROC-AUC and PR-AUC require both classes and a usable continuous model score. MCC ranges from -1 to +1.
//       </p>
//     </>
//   );
// }


// function ConsensusThreatRecords({ data }) {
//   // Records arrive in three groups from the backend. Pagination is client-side
//   // over the returned preview (the API currently caps each group at 250 rows).
//   const [search, setSearch] = useState('');
//   const [selectedRecord, setSelectedRecord] = useState(null);
//   const [rowsPerPage, setRowsPerPage] = useState(10);
//   const [groupPages, setGroupPages] = useState({ threat: 1, review: 1, normal: 1 });
//   const consensus = data.consensus || {};

//   // When the modal is open, stop the page behind it from scrolling and support Escape.
//   useEffect(() => {
//     if (!selectedRecord) return undefined;
//     const previousOverflow = document.body.style.overflow;
//     document.body.style.overflow = 'hidden';
//     const handleKeyDown = (event) => {
//       if (event.key === 'Escape') setSelectedRecord(null);
//     };
//     window.addEventListener('keydown', handleKeyDown);
//     return () => {
//       document.body.style.overflow = previousOverflow;
//       window.removeEventListener('keydown', handleKeyDown);
//     };
//   }, [selectedRecord]);

//   // Start each group at page one when the search text or page size changes.
//   useEffect(() => {
//     setGroupPages({ threat: 1, review: 1, normal: 1 });
//   }, [search, rowsPerPage]);

//   const groups = [
//     {
//       key: 'threat', title: 'Threat records', badge: 'ATTACK MAJORITY',
//       description: 'More than half of the successful models voted Attack. Unanimous rows (all models) are highlighted.',
//       records: data.threat_records || [], total: Number(consensus.attack_majority_records || 0),
//       className: 'consensus-record-group--threat',
//     },
//     {
//       key: 'review', title: '50/50 chance — Review records', badge: 'TIED VOTE',
//       description: 'Exactly half of the successful models voted Attack and half voted Normal. These rows need manual review.',
//       records: data.review_records || [], total: Number(consensus.tie_records || 0),
//       className: 'consensus-record-group--review',
//     },
//     {
//       key: 'normal', title: 'Normal records', badge: 'NORMAL MAJORITY',
//       description: 'More than half of the successful models voted Normal. Unanimous-normal rows are highlighted.',
//       records: data.normal_records || [], total: Number(consensus.normal_majority_records || 0),
//       className: 'consensus-record-group--normal',
//     },
//   ];

//   // Search checks the vote names and every original CSV feature, not only visible columns.
//   const matches = (item) => {
//     if (!search.trim()) return true;
//     const haystack = [
//       item.row,
//       item.models_voting_attack?.join(' '),
//       item.models_voting_normal?.join(' '),
//       JSON.stringify(item.record || {}),
//       item.actual_label,
//       item.decision,
//     ].join(' ').toLowerCase();
//     return haystack.includes(search.trim().toLowerCase());
//   };

//   // Export the records currently returned by the API for the selected group.
//   const exportGroup = (group, records) => {
//     if (!records.length) return;
//     const featureKeys = [...new Set(records.flatMap((item) => Object.keys(item.record || {})))];
//     const headers = ['csv_row', 'group', 'attack_votes', 'normal_votes', 'models_compared', 'agreement_pct',
//       'models_voting_attack', 'models_voting_normal', 'actual_label', ...featureKeys];
//     const rows = records.map((item) => [item.row, item.decision, item.attack_votes, item.normal_votes,
//       item.models_compared, item.agreement_pct, (item.models_voting_attack || []).join('; '),
//       (item.models_voting_normal || []).join('; '), item.actual_label ?? '', ...featureKeys.map((k) => item.record?.[k] ?? '')]);
//     const csv = [headers, ...rows].map((row) => row.map(csvCell).join(',')).join('\r\n');
//     downloadText(`ai-siem-${group.key}-consensus-records.csv`, csv, 'text/csv;charset=utf-8');
//   };

//   const decisionLabel = (decision) => ({
//     unanimous_attack: 'Unanimous threat',
//     majority_attack: 'Threat majority',
//     review: 'Review — tied vote',
//     normal_majority: 'Normal majority',
//     unanimous_normal: 'Unanimous normal',
//   }[decision] || String(decision || 'Consensus result').replaceAll('_', ' '));

//   const inspectButton = (item) => (
//     <button
//       type="button"
//       className="consensus-inspect-button"
//       onClick={() => setSelectedRecord(item)}
//       aria-haspopup="dialog"
//       aria-label={`Inspect CSV record ${item.row}`}
//     >
//       Inspect
//     </button>
//   );

//   const renderGroup = (group) => {
//     const filtered = group.records.filter(matches);
//     const pageCount = Math.max(1, Math.ceil(filtered.length / rowsPerPage));
//     const currentPage = Math.min(groupPages[group.key] || 1, pageCount);
//     const firstIndex = (currentPage - 1) * rowsPerPage;
//     const visibleRecords = filtered.slice(firstIndex, firstIndex + rowsPerPage);
//     const firstShown = filtered.length ? firstIndex + 1 : 0;
//     const lastShown = Math.min(firstIndex + rowsPerPage, filtered.length);

//     return (
//       <section className={`consensus-record-group ${group.className}`} key={group.key}>
//         <div className="consensus-record-group-head">
//           <div>
//             <h4>{group.title} <span className="consensus-group-badge">{group.badge}</span></h4>
//             <p>{group.description}</p>
//           </div>
//           <strong className="consensus-group-count">{num(group.total)} records</strong>
//         </div>

//         {group.total > group.records.length && (
//           <p className="consensus-preview-note">
//             Showing a searchable preview of {num(group.records.length)} returned rows out of {num(group.total)} total records.
//           </p>
//         )}

//         {!filtered.length ? (
//           <div className="empty">
//             <strong>{group.total ? 'No matching records in the loaded preview' : 'No records in this category'}</strong>
//             <span>{group.total ? 'Try another search term. The API returns a limited preview for large groups.' : 'No CSV rows matched this voting category.'}</span>
//           </div>
//         ) : (
//           <>
//             {/* Compact table: keep original CSV features and individual votes in Inspect, not as dozens of columns. */}
//             <div className="table-wrap consensus-records-table-wrap">
//               <table className="data-table consensus-records-table">
//                 <colgroup>
//                   <col className="cons-col-row" />
//                   <col className="cons-col-votes" />
//                   <col className="cons-col-votes" />
//                   <col className="cons-col-agreement" />
//                   <col className="cons-col-outcome" />
//                   <col className="cons-col-label" />
//                   <col className="cons-col-action" />
//                 </colgroup>
//                 <thead>
//                   <tr>
//                     <th>CSV row</th>
//                     <th>Attack votes</th>
//                     <th>Normal votes</th>
//                     <th>Agreement</th>
//                     <th>Consensus result</th>
//                     <th>Actual label</th>
//                     <th>Inspect</th>
//                   </tr>
//                 </thead>
//                 <tbody>
//                   {visibleRecords.map((item) => {
//                     const unanimousAttack = item.attack_votes === item.models_compared;
//                     const unanimousNormal = item.normal_votes === item.models_compared;
//                     return (
//                       <tr
//                         key={`${group.key}-${item.row}`}
//                         className={unanimousAttack ? 'consensus-row--unanimous-attack' : unanimousNormal ? 'consensus-row--unanimous-normal' : ''}
//                       >
//                         <td><strong>#{num(item.row)}</strong></td>
//                         <td><span className="consensus-vote-number is-attack">{item.attack_votes}/{item.models_compared}</span></td>
//                         <td><span className="consensus-vote-number is-normal">{item.normal_votes}/{item.models_compared}</span></td>
//                         <td>{Number(item.agreement_pct || 0).toFixed(1)}%</td>
//                         <td>
//                           <span className={`consensus-outcome-pill ${group.key === 'threat' ? 'is-threat' : group.key === 'review' ? 'is-review' : 'is-normal'}`}>
//                             {unanimousAttack ? 'Unanimous threat' : unanimousNormal ? 'Unanimous normal' : decisionLabel(item.decision)}
//                           </span>
//                         </td>
//                         <td className="consensus-actual-label" title={item.actual_label == null ? 'Not supplied' : String(item.actual_label)}>
//                           {item.actual_label == null ? '—' : String(item.actual_label)}
//                         </td>
//                         <td>{inspectButton(item)}</td>
//                       </tr>
//                     );
//                   })}
//                 </tbody>
//               </table>
//             </div>

//             {/* Pagination replaces nested table scrollbars and keeps long record groups tidy. */}
//             <div className="consensus-pagination">
//               <span className="consensus-pagination-info">
//                 Showing {num(firstShown)}–{num(lastShown)} of {num(filtered.length)} loaded rows
//               </span>
//               <div className="consensus-pagination-controls">
//                 <label>
//                   Rows
//                   <select value={rowsPerPage} onChange={(event) => setRowsPerPage(Number(event.target.value))} aria-label="Rows per page">
//                     {[10, 25, 50].map((size) => <option value={size} key={size}>{size}</option>)}
//                   </select>
//                 </label>
//                 <button type="button" className="btn-ghost" disabled={currentPage <= 1} onClick={() => setGroupPages((old) => ({ ...old, [group.key]: currentPage - 1 }))}>Previous</button>
//                 <span>Page {currentPage} of {pageCount}</span>
//                 <button type="button" className="btn-ghost" disabled={currentPage >= pageCount} onClick={() => setGroupPages((old) => ({ ...old, [group.key]: currentPage + 1 }))}>Next</button>
//               </div>
//             </div>
//           </>
//         )}

//         <button type="button" className="btn-ghost btn-ghost--accent consensus-group-export" onClick={() => exportGroup(group, filtered)} disabled={!filtered.length}>
//           Export loaded group CSV
//         </button>
//       </section>
//     );
//   };

//   const selectedVotes = selectedRecord?.model_votes || {};
//   const selectedFeatures = Object.entries(selectedRecord?.record || {});
//   const modal = selectedRecord && typeof document !== 'undefined' ? createPortal(
//     <div
//       className="consensus-inspector-overlay"
//       role="presentation"
//       onMouseDown={(event) => {
//         // Close only when the dark backdrop itself is clicked.
//         if (event.target === event.currentTarget) setSelectedRecord(null);
//       }}
//     >
//       <section className="consensus-inspector-modal" role="dialog" aria-modal="true" aria-labelledby="consensus-inspector-title">
//         <header className="consensus-inspector-head">
//           <div className="consensus-inspector-heading-copy">
//             <h3 id="consensus-inspector-title">Traffic record inspection</h3>
//             <p>CSV row #{num(selectedRecord.row)} · {decisionLabel(selectedRecord.decision)}</p>
//           </div>
//           <button type="button" className="consensus-inspector-close" onClick={() => setSelectedRecord(null)} aria-label="Close record inspection" title="Close">
//             <span aria-hidden="true">×</span>
//           </button>
//         </header>

//         <div className="consensus-inspector-content">
//           <div className="consensus-inspector-summary-grid">
//             <div><span>Attack votes</span><strong className="is-attack">{num(selectedRecord.attack_votes)}</strong></div>
//             <div><span>Normal votes</span><strong className="is-normal">{num(selectedRecord.normal_votes)}</strong></div>
//             <div><span>Models compared</span><strong>{num(selectedRecord.models_compared)}</strong></div>
//             <div><span>Agreement</span><strong>{Number(selectedRecord.agreement_pct || 0).toFixed(2)}%</strong></div>
//           </div>

//           <section className="consensus-inspector-section">
//             <h4>Individual model votes</h4>
//             <div className="consensus-inspector-votes">
//               {Object.entries(selectedVotes).map(([model, vote]) => (
//                 <span key={model} className={`vote-chip ${String(vote).toLowerCase() === 'attack' ? 'vote-chip--attack' : 'vote-chip--normal'}`}>
//                   <b>{model}</b><span>{String(vote)}</span>
//                 </span>
//               ))}
//               {Object.keys(selectedVotes).length === 0 && <p className="note">Individual model votes are not available for this record.</p>}
//             </div>
//           </section>

//           <section className="consensus-inspector-section">
//             <h4>Original CSV record features</h4>
//             {selectedFeatures.length ? (
//               <div className="consensus-inspector-feature-grid">
//                 {selectedFeatures.map(([key, value]) => (
//                   <div className="consensus-inspector-feature" key={key}>
//                     <span>{key}</span>
//                     <b>{value == null ? '—' : (typeof value === 'object' ? JSON.stringify(value) : String(value))}</b>
//                   </div>
//                 ))}
//               </div>
//             ) : <p className="note">Original feature values were not returned for this record.</p>}
//           </section>

//           <div className="consensus-inspector-actual-label">
//             <span>Ground-truth label</span>
//             <strong>{selectedRecord.actual_label == null ? 'Not supplied in uploaded CSV' : String(selectedRecord.actual_label)}</strong>
//           </div>
//           <p className="consensus-inspector-note">Model voting is a consensus signal, not proof that traffic is malicious or safe. Use the ground-truth label and security investigation to validate the result.</p>
//         </div>
//       </section>
//     </div>,
//     document.body
//   ) : null;

//   return (
//     <>
//       <section className="consensus-records-panel">
//         <div className="consensus-records-heading">
//           <div>
//             <h3 className="card-title">Consensus classification of individual CSV records</h3>
//             <p className="note note--flush">Every model evaluated the same CSV records. Categories are listed in order: Attack majority, 50/50 review, then Normal majority.</p>
//           </div>
//           <span className="tag tag-hot">{consensus.models_compared || 0} successful models</span>
//         </div>
//         <div className="consensus-records-toolbar">
//           <p className="note note--flush">Unanimous Attack is highlighted as the strongest agreement signal. A model vote is not ground-truth proof of malicious traffic.</p>
//           <div className="consensus-record-actions">
//             <input className="search-input" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search row, IP, port, model..." aria-label="Search consensus record groups" />
//           </div>
//         </div>
//         {groups.map(renderGroup)}
//         <p className="consensus-caveat">Interpretation: Attack/Normal categories use the majority vote. Exactly 50% Attack votes are marked Review. Unanimous agreement is a strong signal, not proof; validate with labels and analyst investigation.</p>
//       </section>
//       {modal}
//     </>
//   );
// }

// function CompareTable({ data }) {
//   const ag = data.agreement;
//   const consensus = data.consensus;
//   const hasMetrics = data.models.some((model) => model.metrics);
//   return (
//     <>
//       <div className="run-info">
//         <span className="tag">{DATASET_SHORT[data.dataset] || data.dataset}</span>
//         <span className="tag">{data.file}</span>
//         <span className="tag">{num(data.total_records)} records</span>
//       </div>
//       {consensus && (
//         <section className="consensus-panel">
//           <div className="card-head">
//             <div>
//               <h3 className="card-title">AI consensus detection</h3>
//               <p className="note note--flush">All models analyze the same CSV rows. Unanimous Attack is separated from majority-only Attack and rows needing review.</p>
//             </div>
//             <span className="tag tag-hot">{consensus.models_compared} models</span>
//           </div>
//           <div className="consensus-grid">
//             <div className="consensus-stat consensus-stat--confirmed"><span>Unanimous threats (all models)</span><strong>{num(consensus.unanimous_threats)}</strong></div>
//             <div className="consensus-stat"><span>Majority-only threats</span><strong>{num(consensus.majority_only_threats)}</strong></div>
//             <div className="consensus-stat"><span>All-model normal</span><strong>{num(consensus.unanimous_normal)}</strong></div>
//             <div className="consensus-stat"><span>Split / review</span><strong>{num(consensus.records_requiring_review)}</strong></div>
//             <div className="consensus-stat"><span>Tied votes</span><strong>{num(consensus.tie_records)}</strong></div>
//             <div className="consensus-stat"><span>Majority agreement</span><strong>{consensus.average_majority_agreement_pct}%</strong></div>
//           </div>
//           {consensus.metrics_excluding_ties && (
//             <div className="consensus-metrics">
//               <span>Consensus F1: <strong>{(consensus.metrics_excluding_ties.f1 * 100).toFixed(2)}%</strong></span>
//               <span>Consensus FPR: <strong>{(consensus.metrics_excluding_ties.fpr * 100).toFixed(2)}%</strong></span>
//               <span>Evaluated rows (ties excluded): <strong>{num(consensus.metrics_excluding_ties.labelled_records)}</strong></span>
//             </div>
//           )}
//         </section>
//       )}
//       {ag && (
//         <div className="agree">
//           <div className="agree-bar" role="img" aria-label="How many records the models agree on">
//             <span className="agree-seg agree-seg--threat" style={{ flexGrow: ag.unanimous_threat }} />
//             <span className="agree-seg agree-seg--split" style={{ flexGrow: ag.split }} />
//             <span className="agree-seg agree-seg--normal" style={{ flexGrow: ag.unanimous_normal }} />
//           </div>
//           <ul className="agree-legend">
//             <li><i className="dot dot--threat" />All models flag threat: {num(ag.unanimous_threat)}</li>
//             <li><i className="dot dot--split" />Models disagree: {num(ag.split)}</li>
//             <li><i className="dot dot--normal" />All models see normal: {num(ag.unanimous_normal)}</li>
//           </ul>
//           <p className="note">Average majority agreement: {ag.average_majority_agreement_pct}%</p>
//         </div>
//       )}
//       <div className="table-wrap">
//         <table className="data-table">
//           <thead>
//             <tr>
//               <th>Model</th><th className="is-num">Threats</th><th className="is-num">Threat rate</th>
//               <th className="is-num">Time</th>{hasMetrics && <th className="is-num">F1</th>}
//               {hasMetrics && <th className="is-num">FPR</th>}
//               <th className="is-num">Agreement (non-ties)</th>
//             </tr>
//           </thead>
//           <tbody>
//             {data.models.map((model) => model.status === 'ok' ? (
//               <tr key={model.model}>
//                 <td>{MODEL_SHORT[model.model] || model.model}</td>
//                 <td className="is-num">{num(model.threats)}</td>
//                 <td className="is-num">{model.threat_rate}%</td>
//                 <td className="is-num">{model.seconds}s</td>
//                 {hasMetrics && <td className="is-num">{model.metrics ? `${(model.metrics.f1 * 100).toFixed(2)}%` : 'N/A'}</td>}
//                 {hasMetrics && <td className="is-num">{model.metrics?.fpr != null ? `${(model.metrics.fpr * 100).toFixed(2)}%` : 'N/A'}</td>}
//                 <td className="is-num">{model.agrees_with_majority != null ? `${model.agrees_with_majority}%` : 'N/A'}</td>
//               </tr>
//             ) : (
//               <tr key={model.model}><td>{MODEL_SHORT[model.model] || model.model}</td><td className="is-error" colSpan={hasMetrics ? 6 : 4}>Could not run: {model.detail}</td></tr>
//             ))}
//           </tbody>
//         </table>
//       </div>
//       {/* Row-level result groups are shown once, after the model summary table. */}
//       {consensus && <ConsensusThreatRecords data={data} />}
//     </>
//   );
// }

// function HistoryTable({ history }) {
//   return (
//     <div className="table-wrap">
//       <table className="data-table">
//         <thead><tr><th>Time</th><th>Dataset</th><th>Model</th><th>File</th><th className="is-num">Records</th><th className="is-num">Threats</th><th className="is-num">Threat rate</th><th className="is-num">Time</th></tr></thead>
//         <tbody>{history.map((item) => {
//           const total = Number(item.total_records ?? item.total ?? 0);
//           const threats = Number(item.detected_threats ?? item.threats ?? 0);
//           const rate = total ? (100 * threats / total) : 0;
//           const created = item.created_at ? new Date(item.created_at) : (item.at ? new Date(item.at) : null);
//           return (
//             <tr key={item.id}>
//               <td>{created && !Number.isNaN(created.getTime()) ? created.toLocaleString() : '—'}</td>
//               <td>{DATASET_SHORT[item.dataset] || item.dataset}</td>
//               <td>{MODEL_SHORT[item.model] || item.model}</td>
//               <td className="cell-file" title={item.filename || item.fileName}>{item.filename || item.fileName || '—'}</td>
//               <td className="is-num">{num(total)}</td><td className="is-num">{num(threats)}</td>
//               <td className="is-num">{rate.toFixed(1)}%</td><td className="is-num">{Number(item.elapsed_seconds || 0).toFixed(2)}s</td>
//             </tr>
//           );
//         })}</tbody>
//       </table>
//     </div>
//   );
// }

// function AlertsTable({ alerts, onStatusChange, statusBusyId, onInspect }) {
//   if (!alerts.length) return <div className="empty"><strong>No stored alerts</strong><span>Run a scan to create persistent alert records.</span></div>;
//   return (
//     <div className="table-wrap">
//       <table className="data-table">
//         <thead><tr><th>Alert</th><th>Time</th><th>Dataset / model</th><th>CSV row</th><th>Severity</th><th className="is-num">Score</th><th>Source IP</th><th>Destination IP</th><th>Status</th><th>Update</th><th>Inspect</th></tr></thead>
//         <tbody>{alerts.map((alert) => (
//           <tr key={alert.id}>
//             <td>#{alert.id}</td><td>{new Date(alert.created_at).toLocaleString()}</td>
//             <td>{DATASET_SHORT[alert.dataset] || alert.dataset} / {MODEL_SHORT[alert.model] || alert.model}</td>
//             <td>#{alert.row_number}</td><td><span className={`sev sev--${alert.severity}`}>{alert.severity}</span></td>
//             <td className="is-num">{Number(alert.model_score).toFixed(3)}</td>
//             <td>{alert.source_ip || '—'}</td><td>{alert.destination_ip || '—'}</td>
//             <td><span className={`status-pill status-pill--${alert.status}`}>{alert.status}</span></td>
//             <td>
//               <select className="field-input select-sm" value={alert.status} disabled={statusBusyId === alert.id} onChange={(event) => onStatusChange(alert.id, event.target.value)} aria-label={`Update alert ${alert.id} status`}>
//                 <option value="new">New</option><option value="reviewed">Reviewed</option><option value="resolved">Resolved</option>
//               </select>
//             </td>
//             <td><button type="button" className="btn-ghost" onClick={() => onInspect(alert)}>Inspect</button></td>
//           </tr>
//         ))}</tbody>
//       </table>
//     </div>
//   );
// }

// /* ---------- main app ---------- */
// export default function App() {
//   const [dataset, setDataset] = useState('cicids2017');
//   const [modelType, setModelType] = useState('fcnn');
//   const [file, setFile] = useState(null);
//   const [loading, setLoading] = useState(false);
//   const [result, setResult] = useState(null);
//   const [lastRun, setLastRun] = useState(null);
//   const [error, setError] = useState(null);
//   const [selectedThreat, setSelectedThreat] = useState(null);
//   const [searchTerm, setSearchTerm] = useState('');
//   const [toast, setToast] = useState(null);
//   const [engine, setEngine] = useState('checking');
//   const [tab, setTab] = useState('feed');
//   const [sortKey, setSortKey] = useState('@score');
//   const [sortDir, setSortDir] = useState('desc');
//   const [page, setPage] = useState(1);
//   const [pageSize, setPageSize] = useState(25);
//   const [visibleCols, setVisibleCols] = useState(null);
//   const [showColMenu, setShowColMenu] = useState(false);
//   const [catCol, setCatCol] = useState(null);
//   const [compareResult, setCompareResult] = useState(null);
//   const [comparing, setComparing] = useState(false);
//   const [compareError, setCompareError] = useState(null);
//   const [history, setHistory] = useState([]);
//   const [alerts, setAlerts] = useState([]);
//   const [alertsLoading, setAlertsLoading] = useState(false);
//   const [statusBusyId, setStatusBusyId] = useState(null);
//   const [alertStatusFilter, setAlertStatusFilter] = useState('all');
//   const [profile, setProfile] = useState(null);
//   const [profileLoading, setProfileLoading] = useState(false);
//   const [sevFilter, setSevFilter] = useState('all');
//   const [schemaCheck, setSchemaCheck] = useState(null);
//   const [backendOutdated, setBackendOutdated] = useState(false);

//   const notify = (msg) => {
//     setToast(msg);
//     setTimeout(() => setToast(null), 3500);
//   };

//   // Real backend status. The long timeout covers free-tier cold starts (30-60 s).
//   const checkEngine = useCallback(() => {
//     setEngine('checking');
//     axios
//       .get(`${API_URL}/health`, { timeout: 70000 })
//       .then(() => {
//         setEngine('online');
//         // Only the current backend answers "/" with this service name; older ones return 404
//         axios
//           .get(`${API_URL}/`, { timeout: 15000 })
//           .then((r) => setBackendOutdated(!String(r.data?.version || '').startsWith('4.')))
//           .catch(() => setBackendOutdated(true));
//       })
//       .catch((err) => setEngine(err.response ? 'online' : 'offline'));
//   }, []);

//   const refreshHistory = useCallback(async () => {
//     try {
//       const response = await axios.get(`${API_URL}/history?limit=50`, { timeout: 30000 });
//       setHistory(response.data.items || []);
//     } catch (err) {
//       console.warn('[AI-SIEM] Could not load persistent scan history:', err.message);
//     }
//   }, []);

//   const refreshAlerts = useCallback(async () => {
//     setAlertsLoading(true);
//     try {
//       const response = await axios.get(`${API_URL}/alerts?limit=250`, { timeout: 30000 });
//       setAlerts(response.data.items || []);
//     } catch (err) {
//       console.warn('[AI-SIEM] Could not load persistent alerts:', err.message);
//     } finally {
//       setAlertsLoading(false);
//     }
//   }, []);

//   useEffect(() => {
//     checkEngine();
//     refreshHistory();
//     refreshAlerts();
//   }, [checkEngine, refreshHistory, refreshAlerts]);

//   // Ask the backend to profile a newly selected CSV before the expensive model scan.
//   useEffect(() => {
//     if (!file) {
//       setProfile(null);
//       return undefined;
//     }
//     let cancelled = false;
//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('file', file);
//     setProfileLoading(true);
//     axios.post(`${API_URL}/inspect`, formData, { timeout: 90000 })
//       .then((response) => {
//         if (!cancelled) setProfile(response.data);
//       })
//       .catch((err) => {
//         if (!cancelled) setProfile({ error: errorMessage(err) });
//       })
//       .finally(() => {
//         if (!cancelled) setProfileLoading(false);
//       });
//     return () => { cancelled = true; };
//   }, [file, dataset]);

//   // Escape closes the inspector and the column menu
//   useEffect(() => {
//     if (!selectedThreat && !showColMenu) return undefined;
//     const onKey = (e) => {
//       if (e.key === 'Escape') {
//         setSelectedThreat(null);
//         setShowColMenu(false);
//       }
//     };
//     window.addEventListener('keydown', onKey);
//     return () => window.removeEventListener('keydown', onKey);
//   }, [selectedThreat, showColMenu]);

//   // Compare the CSV header with the columns the chosen dataset's model needs
//   useEffect(() => {
//     if (!file) {
//       setSchemaCheck(null);
//       return undefined;
//     }
//     let cancelled = false;
//     (async () => {
//       try {
//         const [{ data }, header] = await Promise.all([
//           axios.get(`${API_URL}/schema/${dataset}`, { timeout: 90000 }),
//           readCsvHeader(file),
//         ]);
//         if (cancelled) return;
//         const have = new Set(header);
//         setSchemaCheck({
//           dataset,
//           required: data.required_columns.length,
//           missing: data.required_columns.filter((c) => !have.has(c)),
//         });
//       } catch {
//         if (!cancelled) setSchemaCheck(null); // older backend or unreadable file: skip the check
//       }
//     })();
//     return () => {
//       cancelled = true;
//     };
//   }, [file, dataset]);

//   const handleFile = (e) => {
//     const f = e.target.files[0];
//     if (!f) return;
//     if (!f.name.toLowerCase().endsWith('.csv')) {
//       setError('Only .csv files are supported. Export your security logs as CSV and try again.');
//       return;
//     }
//     if (f.size > MAX_UPLOAD_MB * 1024 * 1024) {
//       setError(`This file is ${formatBytes(f.size)}. The upload limit is ${MAX_UPLOAD_MB} MB.`);
//       return;
//     }
//     setError(null);
//     setFile(f);
//     setProfile(null);
//     setResult(null);
//     setCompareResult(null);
//     setCompareError(null);
//   };

//   const handleScan = async (e) => {
//     e.preventDefault();
//     if (!file) {
//       setError('Please upload a valid security log CSV file.');
//       return;
//     }

//     setLoading(true);
//     setError(null);
//     setResult(null);
//     setSelectedThreat(null);

//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('model_type', modelType);
//     formData.append('file', file);

//     try {
//       // Do not attach onUploadProgress here. Some browsers trigger a CORS
//       // preflight for upload progress listeners; diagnose/favor mobile compatibility.
//       const response = await axios.post(`${API_URL}/predict`, formData, {
//         timeout: 600000,
//       });
//       const data = response.data;
//       const hasScores = Array.isArray(data.threat_meta) && data.threat_meta.length > 0;

//       setResult(data);
//       setSearchTerm('');
//       setSevFilter('all');
//       setPage(1);
//       setVisibleCols(null);
//       setCatCol(null);
//       setSortKey(hasScores ? '@score' : '@row');
//       setSortDir(hasScores ? 'desc' : 'asc');
//       setLastRun({ dataset, model: modelType, fileName: file.name, scanId: data.scan_id });
//       setEngine('online');
//       await Promise.all([refreshHistory(), refreshAlerts()]);
//       notify(`Scan #${data.scan_id} completed and saved to scan history.`);
//     } catch (error) {
//       console.error("Prediction request failed:", error);
//       console.error("Request URL:", error.config?.url || `${API_URL}/predict`);
//       console.error("HTTP status:", error.response?.status);
//       console.error("Server response:", error.response?.data);
//       console.error("Error message:", error.message);

//       setError(
//         error.response
//           ? `Backend returned HTTP ${error.response.status}: ${typeof error.response.data?.detail === 'string' ? error.response.data.detail : JSON.stringify(error.response.data || {})}`
//           : `Connection failed: ${error.message}. Request URL: ${error.config?.url || `${API_URL}/predict`}`
//       );
//       if (!error.response) setEngine('offline');
//     } finally {
//       setLoading(false);
//     }
//   };

//   const handleCompare = async () => {
//     if (!file) {
//       setCompareError('Upload a CSV log first, then run the comparison.');
//       return;
//     }
//     setComparing(true);
//     setCompareError(null);

//     const formData = new FormData();
//     formData.append('dataset', dataset);
//     formData.append('file', file);

//     try {
//       const response = await axios.post(`${API_URL}/compare`, formData, {
//         timeout: 1200000,
//       });
//       setCompareResult({ ...response.data, file: file.name });
//       notify('Model comparison completed.');
//     } catch (error) {
//       console.error("Model comparison request failed:", error);
//       console.error("Request URL:", error.config?.url || `${API_URL}/compare`);
//       console.error("HTTP status:", error.response?.status);
//       console.error("Server response:", error.response?.data);
//       console.error("Error message:", error.message);
//       setCompareError(
//         error.response
//           ? `Backend returned HTTP ${error.response.status}: ${typeof error.response.data?.detail === 'string' ? error.response.data.detail : JSON.stringify(error.response.data || {})}`
//           : `Connection failed: ${error.message}. Request URL: ${error.config?.url || `${API_URL}/compare`}`
//       );
//     } finally {
//       setComparing(false);
//     }
//   };

//   /* ----- derived data ----- */
//   const threats = useMemo(() => {
//     if (!result || !result.threat_details) return [];
//     const meta = result.threat_meta || [];
//     return result.threat_details.map((data, id) => ({ id, data, meta: meta[id] || null }));
//   }, [result]);

//   const hasMeta = threats.length > 0 && threats[0].meta !== null;
//   const allCols = useMemo(() => (threats.length ? Object.keys(threats[0].data) : []), [threats]);
//   const defaultCols = useMemo(
//     () => allCols.filter((c) => c !== 'predicted_status').slice(0, 3),
//     [allCols]
//   );
//   const shownCols = visibleCols ? allCols.filter((c) => visibleCols.includes(c)) : defaultCols;

//   const filteredThreats = useMemo(() => {
//     const q = searchTerm.trim().toLowerCase();
//     return threats.filter((t) => {
//       if (sevFilter !== 'all' && t.meta?.severity !== sevFilter) return false;
//       if (!q) return true;
//       return (
//         Object.values(t.data).some((val) => String(val).toLowerCase().includes(q)) ||
//         Boolean(t.meta && t.meta.severity.includes(q))
//       );
//     });
//   }, [threats, searchTerm, sevFilter]);

//   const sortedThreats = useMemo(() => {
//     const dir = sortDir === 'asc' ? 1 : -1;
//     return [...filteredThreats].sort((a, b) => {
//       let r;
//       if (sortKey === '@row') r = a.id - b.id;
//       else if (sortKey === '@score') r = compareValues(a.meta?.score, b.meta?.score);
//       else if (sortKey === '@severity') {
//         r = (SEV_RANK[a.meta?.severity] || 0) - (SEV_RANK[b.meta?.severity] || 0)
//           || compareValues(a.meta?.score, b.meta?.score);
//       } else r = compareValues(a.data[sortKey], b.data[sortKey]);
//       return r * dir;
//     });
//   }, [filteredThreats, sortKey, sortDir]);

//   const pageCount = Math.max(1, Math.ceil(sortedThreats.length / pageSize));
//   const safePage = Math.min(page, pageCount);
//   const pageRows = sortedThreats.slice((safePage - 1) * pageSize, safePage * pageSize);
//   const rangeStart = sortedThreats.length ? (safePage - 1) * pageSize + 1 : 0;
//   const rangeEnd = Math.min(safePage * pageSize, sortedThreats.length);

//   const threatRate = useMemo(() => {
//     if (!result || !result.summary) return 0;
//     const total = Number(result.summary.total_records);
//     const flagged = Number(result.summary.detected_threats);
//     return total > 0 ? Math.min(100, (flagged / total) * 100) : 0;
//   }, [result]);

//   const analytics = useMemo(() => {
//     if (!threats.length) return null;
//     const sev = { high: 0, medium: 0, low: 0 };
//     threats.forEach((t) => {
//       if (t.meta && t.meta.severity in sev) sev[t.meta.severity] += 1;
//     });
//     return {
//       sev,
//       hasSev: sev.high + sev.medium + sev.low > 0,
//       catCols: findCategoricalCols(threats, allCols),
//       timeline: buildTimeline(threats, allCols),
//     };
//   }, [threats, allCols]);

//   const truncated = Boolean(result?.summary?.threats_truncated);
//   const sevTotals = result?.summary?.severity_counts || (analytics ? analytics.sev : null);
//   const catCols = analytics ? analytics.catCols : [];
//   const activeCat =
//     catCol && catCols.includes(catCol)
//       ? catCol
//       : catCols.find((c) => /attack|cat|proto|service|label|port|\bip\b|addr/i.test(c)) || catCols[0] || null;
//   const topList = useMemo(() => (activeCat ? topCounts(threats, activeCat) : []), [threats, activeCat]);

//   /* ----- handlers ----- */
//   const onSort = (key) => {
//     setPage(1);
//     if (key === sortKey) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
//     else {
//       setSortKey(key);
//       setSortDir(key === '@score' || key === '@severity' ? 'desc' : 'asc');
//     }
//   };

//   const toggleCol = (c) =>
//     setVisibleCols((cur) => {
//       const base = cur || defaultCols;
//       return base.includes(c) ? base.filter((x) => x !== c) : [...base, c];
//     });

//   const exportRows = () =>
//     sortedThreats.map(({ id, data, meta }) => ({
//       row: meta?.row || id + 1,
//       ...(meta ? { severity: meta.severity, model_score: meta.score, alert_id: meta.alert_id } : {}),
//       ...data,
//     }));

//   const exportName = () => {
//     const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, '');
//     const run = lastRun || { dataset, model: modelType };
//     return `ai-siem-threats-${run.dataset}-${run.model}-${stamp}`;
//   };

//   const exportCsv = () => {
//     const rows = exportRows();
//     if (!rows.length) return;
//     const cols = Object.keys(rows[0]);
//     const text = [cols.map(csvCell).join(','), ...rows.map((r) => cols.map((c) => csvCell(r[c])).join(','))].join('\n');
//     downloadText(`${exportName()}.csv`, text, 'text/csv;charset=utf-8');
//     notify(`Exported ${num(rows.length)} threats as CSV.`);
//   };

//   const exportJson = () => {
//     const rows = exportRows();
//     if (!rows.length) return;
//     downloadText(`${exportName()}.json`, JSON.stringify(rows, null, 2), 'application/json');
//     notify(`Exported ${num(rows.length)} threats as JSON.`);
//   };

//   // Rebuild the uploaded CSV in the browser and append every row's model output.
//   // The API returns prediction arrays so the backend does not need to echo all benign rows.
//   const exportFullScanCsv = async () => {
//     if (!file || !Array.isArray(result?.all_predictions)) {
//       notify('Run a scan with the selected CSV before exporting the complete result.');
//       return;
//     }
//     try {
//       const parsed = parseCsvDocument(await file.text());
//       if (parsed.length < 2) throw new Error('The selected CSV has no data rows.');
//       const headers = parsed[0];
//       const rows = parsed.slice(1);
//       if (rows.length !== result.all_predictions.length) {
//         throw new Error(`CSV rows (${rows.length}) do not match predictions (${result.all_predictions.length}).`);
//       }
//       const outputHeaders = [...headers, 'predicted_status', 'model_score'];
//       const outputRows = rows.map((row, index) => {
//         const padded = headers.map((_, col) => row[col] ?? '');
//         return [...padded, result.all_predictions[index], result.all_scores?.[index] ?? ''];
//       });
//       const csv = [outputHeaders, ...outputRows].map((row) => row.map(csvCell).join(',')).join('\r\n');
//       downloadText(`${exportName()}-complete.csv`, csv, 'text/csv;charset=utf-8');
//       notify(`Exported all ${num(rows.length)} records with predictions.`);
//     } catch (err) {
//       setError(`Complete export failed: ${err.message}`);
//     }
//   };

//   const handleAlertStatus = async (alertId, status) => {
//     setStatusBusyId(alertId);
//     try {
//       await axios.patch(`${API_URL}/alerts/${alertId}`, { status }, { timeout: 30000 });
//       await refreshAlerts();
//       setSelectedThreat((current) => current && current.meta?.alert_id === alertId
//         ? { ...current, meta: { ...current.meta, status } }
//         : current);
//       notify(`Alert #${alertId} marked ${status}.`);
//     } catch (err) {
//       setError(`Could not update alert status: ${errorMessage(err)}`);
//     } finally {
//       setStatusBusyId(null);
//     }
//   };

//   const handleClearHistory = async () => {
//     try {
//       await axios.delete(`${API_URL}/history`, { timeout: 30000 });
//       await refreshHistory();
//       notify('Persistent scan history cleared.');
//     } catch (err) {
//       setError(`Could not clear history: ${errorMessage(err)}`);
//     }
//   };

//   const handleRowKey = (e, threat) => {
//     if (e.key === 'Enter' || e.key === ' ') {
//       e.preventDefault();
//       setSelectedThreat(threat);
//     }
//   };

//   const busy = loading || comparing;
//   const engineText = {
//     checking: 'Waking up engine...',
//     online: 'API online · models load on demand',
//     offline: 'Backend offline',
//   }[engine];
//   const sortProps = { sortKey, sortDir, onSort };

//   return (
//     <div className="siem">
//       {/* TOAST */}
//       {toast && (
//         <div className="toast" role="status" aria-live="polite">
//           <span className="toast-dot" />
//           <span>
//             <strong>AI-SIEM:</strong> {toast}
//           </span>
//         </div>
//       )}

//       {/* HEADER */}
//       <header className="siem-header">
//         <div className="brand">
//           <svg className="brand-logo" viewBox="0 0 32 32" aria-hidden="true">
//             <path d="M16 3l11 4v8c0 7-4.6 12.3-11 14C9.6 27.3 5 22 5 15V7z" />
//             <path d="M11 16l3.5 3.5L21 12.5" />
//           </svg>
//           <div>
//             <h1 className="brand-title">AI-SIEM</h1>
//             <p className="brand-tagline">
//               AI-driven Security Information and Event Management for intrusion detection
//             </p>
//           </div>
//         </div>
//         <div className={`engine-status ${busy ? 'is-busy' : `is-${engine}`}`}>
//           <span className="engine-dot" />
//           <span>{busy ? 'Analyzing logs' : engineText}</span>
//           {!busy && engine === 'offline' && (
//             <button type="button" className="link-btn" onClick={checkEngine}>Retry</button>
//           )}
//         </div>
//       </header>

//       {API_URL_MISSING && (
//         <div className="alert-warn" role="alert" style={{ margin: '12px 24px' }}>
//           <strong>API URL not set.</strong> This build was made without VITE_API_URL, so it is calling{' '}
//           {API_HOST}. Set VITE_API_URL on the static site and redeploy with a cleared build cache.
//         </div>
//       )}
//       {engine === 'online' && backendOutdated && (
//         <div className="alert-warn" role="alert" style={{ margin: '12px 24px' }}>
//           <strong>Outdated backend.</strong> The server at {API_HOST} is not running the latest code, so scans
//           may fail with errors such as a missing saved_models file. Redeploy the backend service from the
//           latest commit, then reload this page.
//         </div>
//       )}

//       <main className="layout">
//         {/* LEFT: SCAN CONTROLS */}
//         <section className="panel controls" aria-labelledby="controls-title">
//           <div className="panel-head">
//             <h2 className="panel-title" id="controls-title">Scan setup</h2>
//             <span className="tag">v4.0 · M2</span>
//           </div>

//           <form onSubmit={handleScan} className="scan-form">
//             <div>
//               <label className="field-label" htmlFor="dataset">Target dataset</label>
//               <select id="dataset" className="field-input" value={dataset} onChange={(e) => setDataset(e.target.value)}>
//                 {DATASETS.map((d) => (
//                   <option key={d.value} value={d.value}>{d.label}</option>
//                 ))}
//               </select>
//             </div>

//             <div>
//               <label className="field-label" htmlFor="model">Detection model</label>
//               <select id="model" className="field-input" value={modelType} onChange={(e) => setModelType(e.target.value)}>
//                 {MODELS.map((m) => (
//                   <option key={m.value} value={m.value}>{m.label}</option>
//                 ))}
//               </select>
//             </div>

//             <div>
//               <label className="field-label" htmlFor="logs">Security logs (CSV)</label>
//               <div className={`dropzone ${file ? 'has-file' : ''}`}>
//                 <input id="logs" type="file" accept=".csv,text/csv,application/vnd.ms-excel" className="dropzone-input" onChange={handleFile} />
//                 <svg className="dropzone-icon" viewBox="0 0 24 24" aria-hidden="true">
//                   <path d="M12 16V4M7 9l5-5 5 5M4 16v3a1 1 0 001 1h14a1 1 0 001-1v-3" />
//                 </svg>
//                 {file ? (
//                   <>
//                     <span className="dropzone-file">{file.name}</span>
//                     <span className="dropzone-meta">{formatBytes(file.size)}</span>
//                   </>
//                 ) : (
//                   <span>
//                     Drag a CSV log here or <span className="dropzone-link">browse</span>
//                     <span className="dropzone-meta">CSV only, up to {MAX_UPLOAD_MB} MB</span>
//                   </span>
//                 )}
//               </div>
//               {schemaCheck && schemaCheck.dataset === dataset && schemaCheck.missing.length > 0 && (
//                 <div className="alert-warn" role="alert">
//                   <strong>Columns missing.</strong> This file lacks {schemaCheck.missing.length} of the{' '}
//                   {schemaCheck.required} columns the {DATASET_SHORT[dataset]} model needs, such as{' '}
//                   {schemaCheck.missing.slice(0, 3).map((c) => `"${c}"`).join(', ')}. Check the dataset
//                   selection or the file before scanning.
//                 </div>
//               )}
//               {schemaCheck && schemaCheck.dataset === dataset && schemaCheck.missing.length === 0 && (
//                 <p className="field-ok">All {schemaCheck.required} required columns found.</p>
//               )}
//               {(profileLoading || profile) && (
//                 <div className="profile-card">
//                   <div className="card-head">
//                     <h3 className="card-title">Dataset profile</h3>
//                     <span className="tag">Pre-scan check</span>
//                   </div>
//                   {profileLoading && <p className="note">Inspecting CSV structure and feature quality…</p>}
//                   {profile?.error && <p className="profile-error">{profile.error}</p>}
//                   {profile && !profile.error && (
//                     <>
//                       <div className="profile-grid">
//                         <div><span>Records</span><strong>{num(profile.total_records)}</strong></div>
//                         <div><span>Columns</span><strong>{num(profile.total_columns)}</strong></div>
//                         <div><span>Missing cells</span><strong>{num(profile.missing_cells)}</strong></div>
//                         <div><span>Duplicates</span><strong>{num(profile.duplicate_rows)}</strong></div>
//                         <div><span>Numeric</span><strong>{num(profile.numeric_features)}</strong></div>
//                         <div><span>Categorical</span><strong>{num(profile.categorical_features)}</strong></div>
//                       </div>
//                       <p className={profile.schema_valid ? 'field-ok' : 'profile-error'}>
//                         {profile.schema_valid ? 'Dataset schema matches the selected model.' : `Schema mismatch: ${profile.missing_required_columns.length} required columns are missing.`}
//                       </p>
//                       {profile.drift && (
//                         <div className={`drift-card ${profile.drift.changed_feature_count > 0 ? 'drift-card--warning' : ''}`}>
//                           <strong>Batch drift screening</strong>
//                           {!profile.drift.has_baseline ? (
//                             <p>No previous successful scan exists for this dataset yet. The first scan creates the baseline.</p>
//                           ) : (
//                             <>
//                               <p>{profile.drift.message} {num(profile.drift.changed_feature_count)} of {num(profile.drift.features_checked)} numeric features crossed the screening threshold.</p>
//                               {profile.drift.changed_features?.length > 0 && (
//                                 <div className="chips">{profile.drift.changed_features.slice(0, 5).map((item) => <span className="chip" key={item.feature}>{item.feature}: {item.mean_shift_in_baseline_std}σ</span>)}</div>
//                               )}
//                               <small>Heuristic comparison with the last successful scan; not proof of an attack or model degradation.</small>
//                             </>
//                           )}
//                         </div>
//                       )}
//                       {profile.preview_rows?.length > 0 && (
//                         <details className="preview-details">
//                           <summary>Preview first {profile.preview_rows.length} rows</summary>
//                           <div className="table-wrap preview-wrap">
//                             <table className="data-table">
//                               <thead><tr>{profile.preview_columns.map((col) => <th key={col}>{col}</th>)}</tr></thead>
//                               <tbody>{profile.preview_rows.map((row, index) => (
//                                 <tr key={index}>{profile.preview_columns.map((col) => <td key={col}>{row[col] == null ? '—' : String(row[col])}</td>)}</tr>
//                               ))}</tbody>
//                             </table>
//                           </div>
//                         </details>
//                       )}
//                     </>
//                   )}
//                 </div>
//               )}
//             </div>

//             <button type="submit" disabled={loading || (schemaCheck?.dataset === dataset && schemaCheck.missing.length > 0)} className="scan-btn">
//               {loading && <span className="spinner" aria-hidden="true" />}
//               {loading ? 'Analyzing logs...' : 'Run threat scan'}
//             </button>
//           </form>

//           {loading && (
//             <div className="progress" aria-live="polite">
//               <div className="progress-track">
//                 <span className="progress-fill is-indeterminate" />
//               </div>
//               <div className="progress-label">
//                 <span>Uploading CSV and analyzing logs…</span>
//               </div>
//             </div>
//           )}

//           {error && (
//             <div className="alert-error" role="alert">
//               <strong>Error:</strong> {error}
//             </div>
//           )}

//           <div className="panel-foot">
//             <span>Endpoint</span>
//             <span>{API_HOST}</span>
//           </div>
//         </section>

//         {/* RIGHT: SUMMARY + TABS */}
//         <div className="results">
//           {result && (
//             <>
//               <div className="stats">
//                 <div className="stat">
//                   <div>
//                     <p className="stat-label">Total flow records</p>
//                     <p className="stat-value">{num(result.summary.total_records)}</p>
//                   </div>
//                 </div>
//                 <div className="stat stat--green">
//                   <div>
//                     <p className="stat-label">Normal traffic</p>
//                     <p className="stat-value">{num(result.summary.normal_traffic)}</p>
//                   </div>
//                 </div>
//                 <div className="stat stat--magenta">
//                   <div>
//                     <p className="stat-label">Threats flagged</p>
//                     <p className="stat-value">{num(result.summary.detected_threats)}</p>
//                   </div>
//                   <div
//                     className="ring"
//                     style={{ '--pct': threatRate }}
//                     role="img"
//                     aria-label={`${threatRate.toFixed(1)} percent of records flagged`}
//                   >
//                     <span className="ring-text">{threatRate.toFixed(1)}%</span>
//                   </div>
//                 </div>
//                 {result.summary.elapsed_seconds != null && (
//                   <div className="stat stat--amber">
//                     <div>
//                       <p className="stat-label">Scan time</p>
//                       <p className="stat-value">{result.summary.elapsed_seconds}s</p>
//                     </div>
//                   </div>
//                 )}
//               </div>
//               {lastRun && (
//                 <div className="run-info">
//                   <span className="tag">{DATASET_SHORT[lastRun.dataset]}</span>
//                   <span className="tag">{MODEL_SHORT[lastRun.model]}</span>
//                   <span className="tag">{lastRun.fileName}</span>
//                   {lastRun.scanId && <span className="tag">Scan #{lastRun.scanId}</span>}
//                   <button type="button" className="btn-ghost btn-ghost--accent" onClick={exportFullScanCsv}>Export full scan CSV</button>
//                 </div>
//               )}
//             </>
//           )}

//           <div className="pipeline-strip" aria-label="Detection workflow">
//             <span>CSV ingestion</span><i>›</i><span>Validation &amp; cleaning</span><i>›</i>
//             <span>Event encoding / TF-IDF</span><i>›</i><span>Basepoint similarity</span><i>›</i>
//             <span>ANN + ML</span><i>›</i><span>SIEM alerts</span>
//           </div>
//           <section className={`panel feed ${loading ? 'is-scanning' : ''}`}>
//             <div className="tabs" role="tablist" aria-label="Dashboard views">
//               {TABS.map(([key, label]) => (
//                 <button
//                   key={key}
//                   type="button"
//                   role="tab"
//                   id={`tab-${key}`}
//                   aria-selected={tab === key}
//                   aria-controls={`panel-${key}`}
//                   className="tab"
//                   onClick={() => setTab(key)}
//                 >
//                   {label}
//                 </button>
//               ))}
//             </div>

//             {/* ---------- THREAT FEED ---------- */}
//             {tab === 'feed' && (
//               <div role="tabpanel" id="panel-feed" aria-labelledby="tab-feed">
//                 {!result ? (
//                   <div className="empty">
//                     <strong>{loading ? 'Analyzing your logs...' : 'No scan yet'}</strong>
//                     <span>
//                       {loading
//                         ? 'Detected threats will appear here as soon as the scan finishes.'
//                         : 'Choose a dataset and model, upload a CSV log, then run the threat scan.'}
//                     </span>
//                   </div>
//                 ) : threats.length === 0 ? (
//                   <div className="empty empty--safe">
//                     <strong>No threats detected</strong>
//                     <span>Zero malicious anomalies were found in this batch.</span>
//                   </div>
//                 ) : (
//                   <>
//                     {truncated && (
//                       <div className="banner" role="note">
//                         Showing the {num(result.summary.threats_returned)} highest-scoring threats out of{' '}
//                         {num(result.summary.detected_threats)}. Threat-only exports use the returned rows;
//                         the full scan export includes every row with its prediction.
//                       </div>
//                     )}
//                     <div className="toolbar">
//                       <div className="toolbar-actions">
//                         <span className="tag tag-hot">{num(sortedThreats.length)} flagged</span>
//                         <input
//                           type="text"
//                           className="search-input"
//                           placeholder="Filter threats..."
//                           aria-label="Filter threats"
//                           value={searchTerm}
//                           onChange={(e) => {
//                             setSearchTerm(e.target.value);
//                             setPage(1);
//                           }}
//                         />
//                         {hasMeta && analytics && (
//                           <div className="seg-group" role="group" aria-label="Filter by severity">
//                             {['all', 'high', 'medium', 'low'].map((level) => (
//                               <button
//                                 key={level}
//                                 type="button"
//                                 className={`seg seg--${level} ${sevFilter === level ? 'is-active' : ''}`}
//                                 aria-pressed={sevFilter === level}
//                                 onClick={() => {
//                                   setSevFilter(level);
//                                   setPage(1);
//                                 }}
//                               >
//                                 {level === 'all' ? 'All' : level}
//                                 <span className="seg-count">
//                                   {level === 'all' ? num(threats.length) : num(analytics.sev[level])}
//                                 </span>
//                               </button>
//                             ))}
//                           </div>
//                         )}
//                       </div>
//                       <div className="toolbar-actions">
//                         <div className="menu-wrap">
//                           <button
//                             type="button"
//                             className="btn-ghost"
//                             aria-expanded={showColMenu}
//                             onClick={() => setShowColMenu((s) => !s)}
//                           >
//                             Columns ({shownCols.length})
//                           </button>
//                           {showColMenu && (
//                             <>
//                               <div className="menu-scrim" onClick={() => setShowColMenu(false)} />
//                               <div className="menu" role="group" aria-label="Choose columns">
//                                 {allCols.map((c) => (
//                                   <label key={c} className="menu-item">
//                                     <input type="checkbox" checked={shownCols.includes(c)} onChange={() => toggleCol(c)} />
//                                     <span>{c}</span>
//                                   </label>
//                                 ))}
//                               </div>
//                             </>
//                           )}
//                         </div>
//                         <button type="button" className="btn-ghost" onClick={exportCsv}>Export CSV</button>
//                         <button type="button" className="btn-ghost" onClick={exportJson}>Export threats JSON</button>
//                       </div>
//                     </div>

//                     {sortedThreats.length === 0 ? (
//                       <div className="empty">
//                         <strong>No matches</strong>
//                         <span>No threats match your filter. Try a different keyword.</span>
//                       </div>
//                     ) : (
//                       <>
//                         <div className="feed-scroll">
//                           <table className="threat-table">
//                             <thead>
//                               <tr>
//                                 <SortHeader k="@row" label="Row" {...sortProps} />
//                                 {hasMeta ? <SortHeader k="@severity" label="Severity" {...sortProps} /> : <th>Status</th>}
//                                 {hasMeta && <SortHeader k="@score" label="Score" {...sortProps} />}
//                                 {shownCols.map((c) => (
//                                   <SortHeader key={c} k={c} label={c} {...sortProps} />
//                                 ))}
//                                 <th className="col-action">Action</th>
//                               </tr>
//                             </thead>
//                             <tbody>
//                               {pageRows.map((t) => (
//                                 <tr
//                                   key={t.id}
//                                   className="threat-row"
//                                   tabIndex={0}
//                                   onClick={() => setSelectedThreat(t)}
//                                   onKeyDown={(e) => handleRowKey(e, t)}
//                                 >
//                                   <td className="col-index">#{t.meta?.row ?? (t.id + 1)}</td>
//                                   <td><SeverityBadge severity={t.meta?.severity} /></td>
//                                   {hasMeta && (
//                                     <td className="col-score">
//                                       <span className="score">
//                                         <span className="score-bar"><i style={{ width: `${Math.round(t.meta.score * 100)}%` }} /></span>
//                                         {t.meta.score.toFixed(3)}
//                                       </span>
//                                     </td>
//                                   )}
//                                   {shownCols.map((c) => (
//                                     <td key={c} className="col-attr" data-label={c} title={`${c}: ${t.data[c]}`}>
//                                       {t.data[c] === null ? 'null' : String(t.data[c])}
//                                     </td>
//                                   ))}
//                                   <td className="col-action">
//                                     <button
//                                       type="button"
//                                       className="btn-ghost"
//                                       onClick={(e) => {
//                                         e.stopPropagation();
//                                         setSelectedThreat(t);
//                                       }}
//                                     >
//                                       Inspect
//                                     </button>
//                                   </td>
//                                 </tr>
//                               ))}
//                             </tbody>
//                           </table>
//                         </div>

//                         <div className="pager">
//                           <span>
//                             {num(rangeStart)}-{num(rangeEnd)} of {num(sortedThreats.length)}
//                           </span>
//                           <div className="pager-controls">
//                             <label htmlFor="page-size">Rows per page</label>
//                             <select
//                               id="page-size"
//                               className="field-input select-sm"
//                               value={pageSize}
//                               onChange={(e) => {
//                                 setPageSize(Number(e.target.value));
//                                 setPage(1);
//                               }}
//                             >
//                               {PAGE_SIZES.map((s) => (
//                                 <option key={s} value={s}>{s}</option>
//                               ))}
//                             </select>
//                             <button type="button" className="btn-ghost" disabled={safePage <= 1} onClick={() => setPage(safePage - 1)}>
//                               Previous
//                             </button>
//                             <span>Page {safePage} of {pageCount}</span>
//                             <button type="button" className="btn-ghost" disabled={safePage >= pageCount} onClick={() => setPage(safePage + 1)}>
//                               Next
//                             </button>
//                           </div>
//                         </div>
//                       </>
//                     )}
//                   </>
//                 )}
//               </div>
//             )}

//             {/* ---------- ANALYTICS ---------- */}
//             {tab === 'analytics' && (
//               <div role="tabpanel" id="panel-analytics" aria-labelledby="tab-analytics">
//                 {!result ? (
//                   <div className="empty">
//                     <strong>No data to chart</strong>
//                     <span>Run a threat scan to see charts and evaluation metrics.</span>
//                   </div>
//                 ) : (
//                   <div className="analytics">
//                     {truncated && (
//                       <div className="banner card--wide" role="note">
//                         Severity totals and the donut cover all {num(result.summary.detected_threats)} threats.
//                         The value and time charts use the {num(result.summary.threats_returned)} highest-scoring ones.
//                       </div>
//                     )}
//                     <div className="card">
//                       <h3 className="card-title">Normal vs threat traffic</h3>
//                       <div className="donut-wrap">
//                         <div className="donut" style={{ '--p': threatRate }} role="img" aria-label={`${threatRate.toFixed(1)} percent flagged`}>
//                           <div className="donut-center">
//                             <strong>{threatRate.toFixed(1)}%</strong>
//                             <span>flagged</span>
//                           </div>
//                         </div>
//                         <ul className="legend">
//                           <li><i className="dot dot--threat" />Threats: {num(result.summary.detected_threats)}</li>
//                           <li><i className="dot dot--normal" />Normal: {num(result.summary.normal_traffic)}</li>
//                         </ul>
//                       </div>
//                     </div>

//                     {analytics && analytics.hasSev && sevTotals && (
//                       <div className="card">
//                         <h3 className="card-title">Threats by severity</h3>
//                         <BarList
//                           items={[
//                             { label: 'High', value: sevTotals.high, color: 'var(--red)' },
//                             { label: 'Medium', value: sevTotals.medium, color: 'var(--amber)' },
//                             { label: 'Low', value: sevTotals.low, color: 'var(--cyan)' },
//                           ]}
//                         />
//                       </div>
//                     )}

//                     {catCols.length > 0 && (
//                       <div className="card">
//                         <div className="card-head">
//                           <h3 className="card-title">Most common values</h3>
//                           <select
//                             className="field-input select-sm"
//                             aria-label="Column to summarize"
//                             value={activeCat || ''}
//                             onChange={(e) => setCatCol(e.target.value)}
//                           >
//                             {catCols.map((c) => (
//                               <option key={c} value={c}>{c}</option>
//                             ))}
//                           </select>
//                         </div>
//                         <BarList items={topList} />
//                       </div>
//                     )}

//                     {analytics && analytics.timeline && (
//                       <div className="card card--wide">
//                         <h3 className="card-title">Threats over time ({analytics.timeline.col})</h3>
//                         <div className="timeline" role="img" aria-label="Threat count over time">
//                           {analytics.timeline.counts.map((c, i) => (
//                             <span
//                               key={i}
//                               title={`${c} threats`}
//                               style={{ height: `${(c / Math.max(1, ...analytics.timeline.counts)) * 100}%` }}
//                             />
//                           ))}
//                         </div>
//                         <div className="timeline-axis">
//                           <span>{new Date(analytics.timeline.min).toLocaleString()}</span>
//                           <span>{new Date(analytics.timeline.max).toLocaleString()}</span>
//                         </div>
//                       </div>
//                     )}

//                     <div className="card card--wide">
//                       <h3 className="card-title">Evaluation metrics (labelled CSV only)</h3>
//                       {result.metrics ? (
//                         <MetricsPanel metrics={result.metrics} />
//                       ) : (
//                         <p className="note">
//                           Include a ground-truth label/class column in the test CSV to calculate accuracy, precision, recall, F1, FPR and the confusion matrix.
//                         </p>
//                       )}
//                     </div>
//                   </div>
//                 )}
//               </div>
//             )}

//             {/* ---------- MODEL COMPARISON ---------- */}
//             {tab === 'compare' && (
//               <div role="tabpanel" id="panel-compare" aria-labelledby="tab-compare">
//                 <div className="toolbar">
//                   <p className="note note--flush">
//                     Runs your uploaded CSV through all eight models on {DATASET_SHORT[dataset]}.
//                     Large files can take a few minutes.
//                   </p>
//                   <button type="button" className="scan-btn scan-btn--inline" disabled={comparing || loading} onClick={handleCompare}>
//                     {comparing && <span className="spinner" aria-hidden="true" />}
//                     {comparing ? 'Comparing models...' : 'Compare all models'}
//                   </button>
//                 </div>
//                 {compareError && (
//                   <div className="alert-error" role="alert">
//                     <strong>Error:</strong> {compareError}
//                   </div>
//                 )}
//                 {compareResult ? (
//                   <CompareTable data={compareResult} />
//                 ) : (
//                   !compareError && (
//                     <div className="empty">
//                       <strong>{comparing ? 'Running every model...' : 'No comparison yet'}</strong>
//                       <span>
//                         {comparing
//                           ? 'Results appear here when all models have finished.'
//                           : 'Upload a CSV, choose a dataset, then compare all models to see where they agree.'}
//                       </span>
//                     </div>
//                   )
//                 )}
//               </div>
//             )}

//             {/* ---------- ARCHITECTURE MAPPING AND PROJECT CONTRIBUTIONS ---------- */}
//             {tab === 'architecture' && (
//               <div role="tabpanel" id="panel-architecture" aria-labelledby="tab-architecture" className="architecture-view">
//                 <div className="architecture-heading">
//                   <span className="tag">FINAL IMPLEMENTED ARCHITECTURE</span>
//                   <h2>AI-SIEM processing pipeline</h2>
//                   <p className="note">This view maps the running application to the base research workflow and separates the new implementation contributions.</p>
//                 </div>
//                 <div className="architecture-flow">
//                   <article className="architecture-stage">
//                     <span className="stage-number">01</span><h3>Data ingestion</h3>
//                     <p>CSV upload · dataset selection · header/schema validation · dataset preview</p>
//                     <span className="stage-output">Output: validated flow records</span>
//                   </article>
//                   <div className="architecture-arrow">↓</div>
//                   <article className="architecture-stage">
//                     <span className="stage-number">02</span><h3>Event preprocessing &amp; profiling</h3>
//                     <p>Missing/infinite value cleaning → fitted EventEncoder → stored TF-IDF vectorizer → cosine similarity with stored basepoint → scaler and clipping</p>
//                     <span className="stage-output">Output: model-compatible event-profile feature vector</span>
//                   </article>
//                   <div className="architecture-arrow">↓</div>
//                   <article className="architecture-stage architecture-stage--models">
//                     <span className="stage-number">03</span><h3>AI learning / inference engine</h3>
//                     <div className="architecture-models">
//                       <span>FCNN</span><span>1D-CNN</span><span>LSTM</span><span>Random Forest</span><span>Decision Tree</span><span>SVM</span><span>KNN</span><span>Naive Bayes</span>
//                     </div>
//                     <span className="stage-output">Output: class prediction + model score</span>
//                   </article>
//                   <div className="architecture-arrow">↓</div>
//                   <article className="architecture-stage">
//                     <span className="stage-number">04</span><h3>Detection &amp; evaluation</h3>
//                     <p>Normal/Attack result · severity band · confusion matrix · Accuracy · Precision · Recall/TPR · FPR · Specificity · F1 · MCC · ROC-AUC / PR-AUC (when valid)</p>
//                     <span className="stage-output">Output: detection result and measurable evaluation</span>
//                   </article>
//                   <div className="architecture-arrow">↓</div>
//                   <article className="architecture-stage architecture-stage--enhanced">
//                     <span className="stage-number">05</span><h3>Enhanced SIEM operations</h3>
//                     <p>Multi-model consensus · disagreement review · source/destination alert correlation · batch drift screening · persistent SQLite alert queue · status updates · scan history · complete CSV export</p>
//                     <span className="stage-output">Output: analyst-ready threat monitoring</span>
//                   </article>
//                 </div>

//                 <div className="architecture-section">
//                   <h3 className="card-title">Mapping to the base research paper</h3>
//                   <div className="table-wrap">
//                     <table className="data-table">
//                       <thead><tr><th>Research paper phase</th><th>Corresponding project module</th><th>Implementation detail</th></tr></thead>
//                       <tbody>
//                         <tr><td>Collected security events</td><td>CSV ingestion</td><td>Dataset selection, upload, inspection and schema validation</td></tr>
//                         <tr><td>Data parsing / preprocessing</td><td>EventEncoder + cleaning</td><td>Fitted numerical bins, categorical tokens and missing-value handling</td></tr>
//                         <tr><td>TF-IDF normalization</td><td>Stored vectorizer</td><td>Transforms event-token documents using the fitted vectorizer</td></tr>
//                         <tr><td>Event profile / basepoints</td><td>Cosine similarity + scaler</td><td>Compares each vector to stored reference basepoints and prepares model features</td></tr>
//                         <tr><td>ANN learning engine</td><td>FCNN / CNN / LSTM</td><td>Loads saved Keras models for inference</td></tr>
//                         <tr><td>Conventional ML evaluation</td><td>RF / DT / SVM / KNN / NB</td><td>Runs the stored classifiers on the same prepared feature matrix</td></tr>
//                         <tr><td>Real-time threat detection / dashboard</td><td>CSV scan + React SIEM</td><td>Batch-based CSV inference, alerts, analytics and investigation</td></tr>
//                       </tbody>
//                     </table>
//                   </div>
//                   <div className="architecture-caveat">
//                     <strong>Research fidelity note:</strong> The supplied model artifacts use a fitted row-wise event encoder, TF-IDF vectorizer, basepoint similarity and scaler. The paper also describes grouping concurrent events by source/destination using sliding time windows before TF-IDF. That sliding-window aggregation is not inserted into this inference path because it would change the saved models' input distribution and shape. A strict reproduction would require rebuilding the training data and retraining all affected models with the windowed profiles.
//                   </div>
//                 </div>

//                 <div className="architecture-section">
//                   <h3 className="card-title">Our contribution / improvement over the base paper</h3>
//                   <p className="note">The base paper already proposes FCNN, CNN, LSTM and compares conventional ML classifiers. We therefore present the following system-level extensions as our contributions, not the existence of multiple models itself.</p>
//                   <div className="contribution-grid">
//                     <article className="contribution-card"><span>CONTRIBUTION 01</span><h4>Consensus &amp; disagreement analysis</h4><p>Combines predictions from all models that ran successfully, reports majority decisions, identifies tied votes and exposes non-unanimous records for analyst review.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 02</span><h4>False-alarm-aware evaluation</h4><p>Extends evaluation with FPR, TPR, specificity, balanced accuracy, MCC, ROC-AUC and PR-AUC when ground-truth labels and usable scores are present.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 03</span><h4>Persistent alert investigation</h4><p>Stores scan summaries and threat alerts in SQLite and supports New, Reviewed and Resolved workflows across page refreshes.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 04</span><h4>Dataset transparency &amp; export</h4><p>Profiles incoming CSV files before scanning, previews records and exports the complete input dataset with each row's prediction and model score.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 05</span><h4>Cross-record alert correlation</h4><p>Enriches suspicious rows with counts of other alerts sharing source or destination addresses when those columns exist.</p></article>
//                     <article className="contribution-card"><span>CONTRIBUTION 06</span><h4>Batch feature-drift screening</h4><p>Compares numeric feature means with the last successful scan for the same dataset and flags potential distribution shifts for review.</p></article>
//                   </div>
//                 </div>
//               </div>
//             )}

//             {/* ---------- PERSISTENT ALERT QUEUE ---------- */}
//             {tab === 'alerts' && (
//               <div role="tabpanel" id="panel-alerts" aria-labelledby="tab-alerts">
//                 <div className="toolbar alert-toolbar">
//                   <div>
//                     <h3 className="card-title">Persistent alert queue</h3>
//                     <p className="note note--flush">Alerts are stored by the backend in SQLite and remain after a browser refresh.</p>
//                   </div>
//                   <div className="toolbar-actions">
//                     <select className="field-input select-sm" value={alertStatusFilter} onChange={(event) => setAlertStatusFilter(event.target.value)} aria-label="Filter alert status">
//                       <option value="all">All statuses</option><option value="new">New</option><option value="reviewed">Reviewed</option><option value="resolved">Resolved</option>
//                     </select>
//                     <button type="button" className="btn-ghost" onClick={refreshAlerts} disabled={alertsLoading}>{alertsLoading ? 'Refreshing…' : 'Refresh alerts'}</button>
//                   </div>
//                 </div>
//                 <AlertsTable
//                   alerts={alerts.filter((alert) => alertStatusFilter === 'all' || alert.status === alertStatusFilter)}
//                   onStatusChange={handleAlertStatus}
//                   statusBusyId={statusBusyId}
//                   onInspect={(alert) => setSelectedThreat({
//                     id: alert.row_number - 1,
//                     data: alert.record,
//                     meta: {
//                       ...alert.meta,
//                       alert_id: alert.id,
//                       status: alert.status,
//                       row: alert.row_number,
//                       score: alert.model_score,
//                       severity: alert.severity,
//                       similarity_to_normal: alert.similarity_to_normal,
//                       similarity_to_reference: alert.similarity_to_normal,
//                     },
//                   })}
//                 />
//               </div>
//             )}

//             {/* ---------- PERSISTENT HISTORY ---------- */}
//             {tab === 'history' && (
//               <div role="tabpanel" id="panel-history" aria-labelledby="tab-history">
//                 {history.length === 0 ? (
//                   <div className="empty">
//                     <strong>No scans yet</strong>
//                     <span>Completed scans are stored in the backend database and remain available after refresh.</span>
//                   </div>
//                 ) : (
//                   <>
//                     <div className="toolbar">
//                       <p className="note note--flush">Persistent scan summaries. Detailed CSV records remain on your device unless exported.</p>
//                       <button type="button" className="btn-ghost" onClick={handleClearHistory}>Clear history &amp; alerts</button>
//                     </div>
//                     <HistoryTable history={history} />
//                   </>
//                 )}
//               </div>
//             )}
//           </section>
//         </div>
//       </main>

//       {/* INSPECT MODAL */}
//       {selectedThreat && (
//         <div className="modal-backdrop" onClick={() => setSelectedThreat(null)}>
//           <div
//             className="modal"
//             role="dialog"
//             aria-modal="true"
//             aria-labelledby="inspector-title"
//             onClick={(e) => e.stopPropagation()}
//           >
//             <div className="modal-head">
//               <h3 className="panel-title" id="inspector-title">Network flow inspector</h3>
//               <button type="button" className="modal-close" aria-label="Close inspector" onClick={() => setSelectedThreat(null)}>
//                 &times;
//               </button>
//             </div>

//             <div className="modal-body">
//               {selectedThreat.meta && (
//                 <>
//                   <div className="inspect-summary">
//                     <SeverityBadge severity={selectedThreat.meta.severity} />
//                     <span>Model score <strong>{selectedThreat.meta.score.toFixed(3)}</strong></span>
//                     <span>Similarity to reference profile <strong>{(selectedThreat.meta.similarity_to_reference ?? selectedThreat.meta.similarity_to_normal).toFixed(3)}</strong></span>
//                     <span>CSV row <strong>{num(selectedThreat.meta.row)}</strong></span>
//                     {selectedThreat.meta.alert_id && <span>Alert ID <strong>#{selectedThreat.meta.alert_id}</strong></span>}
//                     {selectedThreat.meta.status && <span>Status <strong>{selectedThreat.meta.status}</strong></span>}
//                   </div>
//                   {(selectedThreat.meta.source_ip || selectedThreat.meta.destination_ip) && (
//                     <div className="inspect-correlation">
//                       <h4>Related traffic context</h4>
//                       <p>Source: <strong>{selectedThreat.meta.source_ip || 'Not present'}</strong> · Destination: <strong>{selectedThreat.meta.destination_ip || 'Not present'}</strong></p>
//                       <p>Threat records sharing source: <strong>{num(selectedThreat.meta.related_source_alerts || 0)}</strong> · sharing destination: <strong>{num(selectedThreat.meta.related_destination_alerts || 0)}</strong></p>
//                       <p className="note">This is post-detection correlation across the uploaded CSV, not proof that the IP is malicious.</p>
//                     </div>
//                   )}
//                   {selectedThreat.meta.unusual_events.length > 0 && (
//                     <div className="inspect-events">
//                       <h4>Most unusual events compared with normal traffic</h4>
//                       <div className="chips">
//                         {selectedThreat.meta.unusual_events.map((ev) => (
//                           <span className="chip" key={ev}>
//                             <span className="chip-val">{ev}</span>
//                           </span>
//                         ))}
//                       </div>
//                       <p>
//                         These vectorized event features are greater than the stored reference basepoint.
//                         They describe differences from the reference profile, not the model&apos;s internal reasoning.
//                       </p>
//                     </div>
//                   )}
//                 </>
//               )}
//               {Object.entries(selectedThreat.data).map(([key, val]) => (
//                 <div key={key} className="kv-row">
//                   <span className="kv-key">{key}</span>
//                   <span className="kv-val">{val !== null ? String(val) : 'null'}</span>
//                 </div>
//               ))}
//             </div>

//             <div className="modal-foot modal-foot--actions">
//               {selectedThreat.meta?.alert_id && (
//                 <>
//                   <button type="button" className="btn-ghost" disabled={statusBusyId === selectedThreat.meta.alert_id} onClick={() => handleAlertStatus(selectedThreat.meta.alert_id, 'reviewed')}>Mark reviewed</button>
//                   <button type="button" className="btn-ghost" disabled={statusBusyId === selectedThreat.meta.alert_id} onClick={() => handleAlertStatus(selectedThreat.meta.alert_id, 'resolved')}>Resolve alert</button>
//                 </>
//               )}
//               <button type="button" className="scan-btn" onClick={() => setSelectedThreat(null)}>Close inspector</button>
//             </div>
//           </div>
//         </div>
//       )}
//     </div>
//   );
// }

import React, { useState, useMemo, useEffect, useCallback } from 'react';
import { createPortal } from 'react-dom';
import axios from 'axios';
import './App1.css';

/* -------------------------------------------------------------------------- */
/* AI-SIEM dashboard                                                          */
/* Graphs are written with SVG/CSS so no chart package is required.            */
/* -------------------------------------------------------------------------- */

const API_URL = (
  import.meta.env.DEV
    ? 'http://127.0.0.1:8000'
    : (import.meta.env.VITE_API_URL || 'https://cybersecurity-ann-api.onrender.com')
).trim().replace(/\/+$/, '');
const API_HOST = API_URL.replace(/^https?:\/\//, '');
const API_URL_MISSING = import.meta.env.PROD && !/^https:\/\//i.test(API_URL);
const MAX_UPLOAD_MB = Number(import.meta.env.VITE_MAX_UPLOAD_MB || 30);
const PAGE_SIZES = [10, 25, 50, 100];
const SEV_RANK = { high: 3, medium: 2, low: 1 };

const DATASETS = [
  { value: 'cicids2017', label: 'CICIDS2017 (Network Flows)' },
  { value: 'nsl_kdd', label: 'NSL-KDD (Signatures)' },
  { value: 'unsw_nb15', label: 'UNSW-NB15 (Modern Threats)' },
];
const MODELS = [
  { value: 'fcnn', label: 'FCNN (Deep Neural Net)' },
  { value: 'cnn', label: '1D-CNN (Spatial Extraction)' },
  { value: 'lstm', label: 'LSTM (Temporal Sequence)' },
  { value: 'random_forest', label: 'Random Forest' },
  { value: 'decision_tree', label: 'Decision Tree' },
  { value: 'svm', label: 'Support Vector Machine' },
  { value: 'knn', label: 'K-Nearest Neighbors' },
  { value: 'naive_bayes', label: 'Naive Bayes' },
];
const DATASET_SHORT = { cicids2017: 'CICIDS2017', nsl_kdd: 'NSL-KDD', unsw_nb15: 'UNSW-NB15' };
const MODEL_SHORT = {
  fcnn: 'FCNN', cnn: '1D-CNN', lstm: 'LSTM', random_forest: 'Random Forest',
  decision_tree: 'Decision Tree', svm: 'SVM', knn: 'KNN', naive_bayes: 'Naive Bayes',
};
const TABS = [
  ['feed', 'Threat feed'], ['analytics', 'Analytics'], ['compare', 'Model comparison'],
  ['universal', 'Universal Data Intelligence'], ['architecture', 'Architecture & contributions'],
  ['alerts', 'Alert queue'], ['history', 'Scan history'],
];

// These are the logical backend stages. The current API returns one response
// after inference, so the progress UI is a guided workflow indicator, not live
// per-stage telemetry from FastAPI.
const SCAN_STAGES = [
  { title: 'CSV ingestion', detail: 'Uploading the security log file' },
  { title: 'Validation & cleaning', detail: 'Checking columns and preparing records' },
  { title: 'Event encoding / TF-IDF', detail: 'Converting event fields into feature vectors' },
  { title: 'Basepoint similarity', detail: 'Comparing events with stored reference profiles' },
  { title: 'AI / ML inference', detail: 'Running the selected detection model' },
  { title: 'Alert generation', detail: 'Preparing predictions, metrics and SIEM results' },
];

/* -------------------------------- helpers --------------------------------- */
const num = (value) => Number(value ?? 0).toLocaleString();
const isNil = (value) => value === null || value === undefined || value === '';
const pct = (value, digits = 2) => value == null || Number.isNaN(Number(value)) ? 'N/A' : `${(Number(value) * 100).toFixed(digits)}%`;
const formatBytes = (bytes) => bytes < 1024 * 1024 ? `${(bytes / 1024).toFixed(1)} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`;
const safeText = (value) => value == null ? '—' : String(value);

function compareValues(a, b) {
  if (isNil(a) || isNil(b)) return isNil(a) === isNil(b) ? 0 : isNil(a) ? -1 : 1;
  const x = Number(a); const y = Number(b);
  if (!Number.isNaN(x) && !Number.isNaN(y)) return x - y;
  return String(a).localeCompare(String(b));
}
function csvCell(value) {
  if (value === null || value === undefined) return '';
  let text = String(value);
  if (typeof value === 'string' && /^[=+\-@]/.test(value) && Number.isNaN(Number(value))) text = `'${text}`;
  return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}
function downloadText(filename, text, mime) {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const anchor = document.createElement('a');
  anchor.href = url; anchor.download = filename;
  document.body.appendChild(anchor); anchor.click(); anchor.remove();
  URL.revokeObjectURL(url);
}
function errorMessage(error) {
  const detail = error.response?.data?.detail;
  if (typeof detail === 'string') return detail;
  if (error.response?.status === 413) return 'The file is too large for the server.';
  if (error.response) return 'The server rejected this request. Check the dataset, model and CSV file.';
  if (error.code === 'ECONNABORTED') return 'The request timed out. The server may still be starting; try again shortly.';
  return `Could not reach the backend at ${API_HOST}. Check that the API is running and reachable.`;
}
function parseCsvLine(line) {
  const values = []; let current = ''; let quoted = false;
  for (let i = 0; i < line.length; i += 1) {
    const char = line[i];
    if (quoted) {
      if (char === '"' && line[i + 1] === '"') { current += '"'; i += 1; }
      else if (char === '"') quoted = false;
      else current += char;
    } else if (char === '"') quoted = true;
    else if (char === ',') { values.push(current); current = ''; }
    else current += char;
  }
  values.push(current); return values;
}
function parseCsvDocument(text) {
  const rows = []; let row = []; let field = ''; let quoted = false;
  const source = String(text).replace(/^\uFEFF/, '');
  for (let i = 0; i < source.length; i += 1) {
    const char = source[i];
    if (quoted) {
      if (char === '"' && source[i + 1] === '"') { field += '"'; i += 1; }
      else if (char === '"') quoted = false;
      else field += char;
    } else if (char === '"') quoted = true;
    else if (char === ',') { row.push(field); field = ''; }
    else if (char === '\n') { row.push(field.replace(/\r$/, '')); if (row.some((v) => v !== '')) rows.push(row); row = []; field = ''; }
    else field += char;
  }
  row.push(field.replace(/\r$/, ''));
  if (row.some((v) => v !== '')) rows.push(row);
  return rows;
}
async function readCsvHeader(file) {
  const text = await file.slice(0, 256 * 1024).text();
  return parseCsvLine(text.replace(/^\uFEFF/, '').split(/\r?\n/)[0]).map((column) => column.trim());
}
function toTimestamp(value) {
  if (isNil(value)) return NaN;
  if (typeof value === 'number') return value >= 1e11 ? value : value >= 1e9 ? value * 1000 : NaN;
  return Date.parse(String(value));
}
function buildTimeline(threats, columns, bins = 24) {
  for (const column of columns.filter((item) => /time|date|stamp/i.test(item))) {
    const stamps = threats.map((threat) => toTimestamp(threat.data[column])).filter((stamp) => !Number.isNaN(stamp));
    if (stamps.length < 2 || stamps.length < threats.length * 0.8) continue;
    const min = Math.min(...stamps); const max = Math.max(...stamps);
    if (min === max) continue;
    const counts = new Array(bins).fill(0);
    stamps.forEach((stamp) => { counts[Math.min(bins - 1, Math.floor(((stamp - min) / (max - min)) * bins))] += 1; });
    return { column, min, max, counts };
  }
  return null;
}
function findCategoricalCols(threats, columns) {
  const sample = threats.slice(0, 5000);
  return columns.filter((column) => {
    if (column === 'predicted_status') return false;
    const seen = new Set(sample.map((threat) => String(threat.data[column])));
    if (sample.length > 1 && seen.size < 2) return false;
    if (sample.length >= 3 && seen.size === sample.length) return false;
    return seen.size <= 25 || seen.size <= sample.length * 0.5;
  });
}
function topCounts(threats, column, count = 8) {
  const counts = new Map();
  threats.forEach((threat) => { const key = String(threat.data[column]); counts.set(key, (counts.get(key) || 0) + 1); });
  return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, count).map(([label, value]) => ({ label, value }));
}

/* -------------------------- reusable chart pieces ------------------------- */
function HorizontalBarChart({ title, description, items = [], valueSuffix = '', valueFormatter, emptyText = 'No chart data available.' }) {
  const valid = items.filter((item) => Number.isFinite(Number(item.value)));
  const max = Math.max(1, ...valid.map((item) => Number(item.value)));
  const height = Math.max(88, valid.length * 42 + 20);
  const labelWidth = 150; const chartWidth = 420; const rowHeight = 42;
  return (
    <section className="viz-card">
      <div className="viz-card-head"><div><h3>{title}</h3>{description && <p>{description}</p>}</div></div>
      {!valid.length ? <p className="viz-empty">{emptyText}</p> : (
        <div className="hbar-chart">
          <svg viewBox={`0 0 ${labelWidth + chartWidth + 80} ${height}`} role="img" aria-label={title}>
            {valid.map((item, index) => {
              const y = 10 + index * rowHeight;
              const width = Math.max(2, (Number(item.value) / max) * chartWidth);
              const formatted = valueFormatter ? valueFormatter(item.value) : `${Number(item.value).toFixed(2)}${valueSuffix}`;
              return (
                <g key={`${item.label}-${index}`}>
                  <text x="0" y={y + 20} className="chart-label">{String(item.label).length > 21 ? `${String(item.label).slice(0, 19)}…` : item.label}</text>
                  <rect x={labelWidth} y={y + 5} width={chartWidth} height="17" rx="8.5" className="chart-track" />
                  <rect x={labelWidth} y={y + 5} width={width} height="17" rx="8.5" className="chart-bar" />
                  <text x={labelWidth + chartWidth + 10} y={y + 19} className="chart-value">{formatted}</text>
                  <title>{`${item.label}: ${formatted}`}</title>
                </g>
              );
            })}
          </svg>
        </div>
      )}
    </section>
  );
}


/* A large vertical bar chart used for model benchmarks and evaluation scores. */
function VerticalBarChart({
  title,
  description,
  items = [],
  valueFormatter,
  maxValue,
  emptyText = 'No chart data available.',
  headerExtra = null,
  embedded = false,
}) {
  const valid = items
    .map((item) => ({ ...item, value: Number(item.value) }))
    .filter((item) => Number.isFinite(item.value));
  const highest = Math.max(1, ...valid.map((item) => item.value));
  const rawCeiling = Math.max(1, highest * 1.08);
  const magnitude = 10 ** Math.floor(Math.log10(rawCeiling));
  const normalized = rawCeiling / magnitude;
  const niceStep = normalized <= 1 ? 1 : normalized <= 2 ? 2 : normalized <= 5 ? 5 : 10;
  const calculatedCeiling = niceStep * magnitude;
  const ceiling = Number.isFinite(Number(maxValue)) ? Number(maxValue) : calculatedCeiling;
  const wholeNumberTicks = valid.every((item) => Number.isInteger(item.value));
  const chartWidth = Math.max(1120, valid.length * 145 + 110);
  const chartHeight = 470;
  const left = 78;
  const right = 34;
  const top = 42;
  const bottom = 112;
  const plotWidth = chartWidth - left - right;
  const plotHeight = chartHeight - top - bottom;
  const band = valid.length ? plotWidth / valid.length : plotWidth;
  const barWidth = Math.min(76, band * 0.56);
  const ticks = 5;
  const format = valueFormatter || ((value) => Number(value).toLocaleString(undefined, { maximumFractionDigits: 2 }));
  const wrapLabel = (label) => {
    const words = String(label).split(/\s+/).filter(Boolean);
    if (words.length <= 1) return [String(label)];
    if (words.length === 2) return words;
    const first = words.slice(0, Math.ceil(words.length / 2)).join(' ');
    const second = words.slice(Math.ceil(words.length / 2)).join(' ');
    return [first, second];
  };
  const rootClass = embedded ? 'vertical-chart-embedded' : 'viz-card vertical-viz-card';

  return (
    <section className={rootClass}>
      <div className="viz-card-head vertical-chart-head">
        <div>
          <h3>{title}</h3>
          {description && <p>{description}</p>}
        </div>
        {headerExtra}
      </div>
      {!valid.length ? <p className="viz-empty">{emptyText}</p> : (
        <div className="vertical-chart-scroll">
          <svg
            className="vertical-chart-svg"
            viewBox={`0 0 ${chartWidth} ${chartHeight}`}
            role="img"
            aria-label={title}
          >
            {Array.from({ length: ticks + 1 }, (_, index) => {
              const value = ceiling - (ceiling / ticks) * index;
              const y = top + (plotHeight / ticks) * index;
              return (
                <g key={`tick-${index}`}>
                  <line x1={left} y1={y} x2={chartWidth - right} y2={y} className="vertical-chart-gridline" />
                  <text x={left - 14} y={y + 5} textAnchor="end" className="vertical-chart-tick">
                    {(wholeNumberTicks ? Math.round(value) : Number(value.toFixed(2))).toLocaleString(undefined, { maximumFractionDigits: wholeNumberTicks ? 0 : 2 })}
                  </text>
                </g>
              );
            })}
            {valid.map((item, index) => {
              const xCenter = left + band * (index + 0.5);
              const barHeight = Math.max(0, Math.min(plotHeight, (item.value / ceiling) * plotHeight));
              const y = top + plotHeight - barHeight;
              const labelLines = wrapLabel(item.label);
              const formatted = format(item.value);
              return (
                <g key={`${item.label}-${index}`} className="vertical-chart-column">
                  <rect
                    x={xCenter - barWidth / 2}
                    y={y}
                    width={barWidth}
                    height={Math.max(item.value > 0 ? 2 : 0, barHeight)}
                    rx="9"
                    className={`vertical-chart-bar vertical-chart-bar--${index % 6}`}
                  />
                  <text x={xCenter} y={Math.max(top - 8, y - 12)} textAnchor="middle" className="vertical-chart-value">
                    {formatted}
                  </text>
                  <text x={xCenter} y={chartHeight - bottom + 27} textAnchor="middle" className="vertical-chart-label">
                    {labelLines.map((line, lineIndex) => (
                      <tspan key={`${line}-${lineIndex}`} x={xCenter} dy={lineIndex === 0 ? 0 : 17}>{line}</tspan>
                    ))}
                  </text>
                  <title>{`${item.label}: ${formatted}`}</title>
                </g>
              );
            })}
            <line x1={left} y1={top + plotHeight} x2={chartWidth - right} y2={top + plotHeight} className="vertical-chart-axis" />
          </svg>
        </div>
      )}
    </section>
  );
}

function DonutChart({ title, description, data = [], centerValue, centerLabel = 'Total' }) {
  const values = data.map((item) => Math.max(0, Number(item.value) || 0));
  const total = values.reduce((sum, value) => sum + value, 0);
  const colors = ['#2878e8', '#18a879', '#f4a62a', '#e15b77', '#8068d9', '#19a7b6'];
  let offset = 0;
  const circumference = 2 * Math.PI * 54;
  return (
    <section className="viz-card donut-viz-card">
      <div className="viz-card-head"><div><h3>{title}</h3>{description && <p>{description}</p>}</div></div>
      {!total ? <p className="viz-empty">No chart data available.</p> : (
        <div className="donut-viz-layout">
          <div className="donut-svg-wrap">
            <svg viewBox="0 0 140 140" role="img" aria-label={title}>
              <circle cx="70" cy="70" r="54" fill="none" stroke="#e9eef5" strokeWidth="17" />
              {values.map((value, index) => {
                const dash = (value / total) * circumference;
                const dashOffset = -offset;
                offset += dash;
                return <circle key={`${data[index].label}-${index}`} cx="70" cy="70" r="54" fill="none" stroke={colors[index % colors.length]} strokeWidth="17" strokeDasharray={`${dash} ${circumference - dash}`} strokeDashoffset={dashOffset} transform="rotate(-90 70 70)" />;
              })}
              <text x="70" y="66" textAnchor="middle" className="donut-center-value">{centerValue ?? num(total)}</text>
              <text x="70" y="84" textAnchor="middle" className="donut-center-label">{centerLabel}</text>
            </svg>
          </div>
          <div className="donut-legend">
            {data.map((item, index) => (
              <div className="donut-legend-row" key={`${item.label}-${index}`}>
                <span className="donut-legend-dot" style={{ background: colors[index % colors.length] }} />
                <span className="donut-legend-name">{item.label}</span>
                <strong>{num(item.value)} <small>{total ? `${(Number(item.value) / total * 100).toFixed(1)}%` : '0%'}</small></strong>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}

function MetricCards({ metrics }) {
  if (!metrics) return null;
  const entries = [
    ['Accuracy', metrics.accuracy], ['Precision', metrics.precision], ['Recall / TPR', metrics.tpr ?? metrics.recall],
    ['F1 score', metrics.f1], ['False positive rate', metrics.fpr], ['Specificity', metrics.specificity],
    ['Balanced accuracy', metrics.balanced_accuracy], ['ROC-AUC', metrics.roc_auc], ['PR-AUC', metrics.pr_auc],
    ['MCC', metrics.mcc == null ? null : Number(metrics.mcc)],
  ].filter(([, value]) => value != null);
  return (
    <div className="metric-grid">
      {entries.map(([label, value]) => (
        <div className="metric" key={label}><span className="metric-label">{label}</span><strong className="metric-value">{label === 'MCC' ? Number(value).toFixed(3) : pct(value)}</strong></div>
      ))}
    </div>
  );
}

function ConfusionMatrix({ metrics, title = 'Confusion matrix' }) {
  const matrix = metrics?.confusion_matrix;
  if (!matrix) return <p className="note">Confusion-matrix values were not returned by the API.</p>;
  const cells = [
    { label: 'True negatives', short: 'TN', value: matrix.tn, kind: 'good' },
    { label: 'False positives', short: 'FP', value: matrix.fp, kind: 'bad' },
    { label: 'False negatives', short: 'FN', value: matrix.fn, kind: 'bad' },
    { label: 'True positives', short: 'TP', value: matrix.tp, kind: 'good' },
  ];
  return (
    <div className="confusion-block">
      <h4>{title}</h4>
      <div className="confusion-matrix">
        <div className="cm-axis">Actual ↓ / Predicted →</div>
        <div className="cm-axis">Normal</div><div className="cm-axis">Attack</div>
        <div className="cm-axis">Normal</div>
        {cells.slice(0, 2).map((cell) => <div key={cell.short} className={`cm-box cm-box--${cell.kind}`}><b>{num(cell.value)}</b><span>{cell.short} · {cell.label}</span></div>)}
        <div className="cm-axis">Attack</div>
        {cells.slice(2, 4).map((cell) => <div key={cell.short} className={`cm-box cm-box--${cell.kind}`}><b>{num(cell.value)}</b><span>{cell.short} · {cell.label}</span></div>)}
      </div>
      <p className="note">Low false positives reduce false alarms; low false negatives reduce missed attacks.</p>
    </div>
  );
}

function EvaluationPanel({ metrics }) {
  if (!metrics) return <p className="note">Include a ground-truth label/class column in the test CSV to calculate evaluation metrics.</p>;
  const qualityItems = [
    { label: 'Accuracy', value: metrics.accuracy }, { label: 'Precision', value: metrics.precision },
    { label: 'Recall / TPR', value: metrics.tpr ?? metrics.recall }, { label: 'F1 score', value: metrics.f1 },
    { label: 'Specificity', value: metrics.specificity }, { label: 'Balanced accuracy', value: metrics.balanced_accuracy },
  ].filter((item) => item.value != null).map((item) => ({ ...item, value: Number(item.value) * 100 }));
  const cm = metrics.confusion_matrix || {};
  const correct = Number(cm.tn || 0) + Number(cm.tp || 0);
  const incorrect = Number(cm.fp || 0) + Number(cm.fn || 0);
  return (
    <div className="evaluation-panel">
      <MetricCards metrics={metrics} />
      <div className="viz-grid viz-grid--two">
        <VerticalBarChart embedded title="Evaluation score comparison" description="Higher is generally better for these quality metrics. Values are percentages." items={qualityItems} maxValue={100} valueFormatter={(value) => `${Number(value).toFixed(1)}%`} />
        <DonutChart title="Correct vs incorrect predictions" description="Based on the confusion-matrix counts." data={[{ label: 'Correct (TN + TP)', value: correct }, { label: 'Incorrect (FP + FN)', value: incorrect }]} centerValue={pct(correct + incorrect ? correct / (correct + incorrect) : null, 1)} centerLabel="Correct" />
      </div>
      <ConfusionMatrix metrics={metrics} />
      <p className="note">Calculated on {num(metrics.labelled_records)} labelled rows using the “{safeText(metrics.label_column)}” column. ROC-AUC and PR-AUC require both classes and a usable continuous model score. MCC ranges from −1 to +1.</p>
    </div>
  );
}

function SeverityBadge({ severity }) {
  return severity ? <span className={`sev sev--${severity}`}>{severity}</span> : <span className="badge-threat">Threat detected</span>;
}
function SortHeader({ sortKey, name, label, sortDir, onSort }) {
  const active = sortKey === name;
  return <th aria-sort={active ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}><button type="button" className="th-btn" onClick={() => onSort(name)}>{label}<span className="th-arrow">{active ? (sortDir === 'asc' ? '▲' : '▼') : '↕'}</span></button></th>;
}
function BarList({ items }) {
  const max = Math.max(1, ...items.map((item) => item.value));
  return <ul className="bars">{items.map((item) => <li key={item.label}><span className="bar-label" title={item.label}>{item.label}</span><span className="bar-track"><span className="bar-fill" style={{ width: `${item.value / max * 100}%` }} /></span><span className="bar-value">{num(item.value)}</span></li>)}</ul>;
}

/* -------------------------- comparison visualizations --------------------- */
const COMPARISON_METRICS = [
  ['accuracy', 'Accuracy'], ['precision', 'Precision'], ['recall', 'Recall'], ['tpr', 'TPR'], ['f1', 'F1 score'],
  ['fpr', 'False positive rate'], ['specificity', 'Specificity'], ['balanced_accuracy', 'Balanced accuracy'],
  ['roc_auc', 'ROC-AUC'], ['pr_auc', 'PR-AUC'],
];
function GroupedMetricBars({ models }) {
  const metricDefs = [
    { key: 'accuracy', label: 'Accuracy', color: '#347fe0' },
    { key: 'precision', label: 'Precision', color: '#20a47f' },
    { key: 'recall', alternate: 'tpr', label: 'Recall', color: '#e3a13b' },
    { key: 'f1', label: 'F1 score', color: '#846cda' },
  ];
  const rows = models.map((model) => ({
    label: MODEL_SHORT[model.model] || model.model,
    values: metricDefs.map((metric) => {
      const raw = model.metrics?.[metric.key] ?? (metric.alternate ? model.metrics?.[metric.alternate] : null);
      return raw == null ? null : Math.max(0, Math.min(100, Number(raw) * 100));
    }),
  })).filter((row) => row.values.some((value) => value != null));

  const width = Math.max(1120, rows.length * 145 + 110);
  const height = 500;
  const left = 76;
  const right = 32;
  const top = 44;
  const bottom = 116;
  const plotHeight = height - top - bottom;
  const plotWidth = width - left - right;
  const band = rows.length ? plotWidth / rows.length : plotWidth;
  const barWidth = Math.min(23, band * 0.15);
  const gap = Math.min(8, band * 0.045);
  const groupWidth = metricDefs.length * barWidth + (metricDefs.length - 1) * gap;

  return (
    <section className="viz-card vertical-viz-card grouped-metric-card">
      <div className="viz-card-head">
        <div>
          <h3>Evaluation metrics across models</h3>
          <p>Vertical grouped bars compare Accuracy, Precision, Recall and F1 on the same 0–100% scale.</p>
        </div>
      </div>
      {!rows.length ? <p className="viz-empty">No labelled evaluation metrics were returned for this comparison. Upload a CSV containing a usable ground-truth label column.</p> : <>
        <div className="grouped-metric-legend">
          {metricDefs.map((metric) => <span key={metric.key}><i style={{ background: metric.color }} />{metric.label}</span>)}
        </div>
        <div className="vertical-chart-scroll">
          <svg className="vertical-chart-svg grouped-vertical-svg" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Vertical grouped bar chart comparing evaluation metrics across models">
            {[0, 20, 40, 60, 80, 100].map((tick) => {
              const y = top + plotHeight - (tick / 100) * plotHeight;
              return <g key={tick}><line x1={left} y1={y} x2={width - right} y2={y} className="vertical-chart-gridline" /><text x={left - 14} y={y + 5} textAnchor="end" className="vertical-chart-tick">{tick}%</text></g>;
            })}
            {rows.map((row, rowIndex) => {
              const center = left + band * (rowIndex + 0.5);
              const startX = center - groupWidth / 2;
              const labelWords = row.label.split(/\s+/);
              const firstLine = labelWords.length > 1 ? labelWords[0] : row.label;
              const secondLine = labelWords.length > 1 ? labelWords.slice(1).join(' ') : '';
              return <g key={row.label}>
                {row.values.map((value, metricIndex) => {
                  if (value == null) return null;
                  const barHeight = value / 100 * plotHeight;
                  const x = startX + metricIndex * (barWidth + gap);
                  const y = top + plotHeight - barHeight;
                  return <g key={metricDefs[metricIndex].key}><rect x={x} y={y} width={barWidth} height={Math.max(2, barHeight)} rx="5" fill={metricDefs[metricIndex].color} /><title>{`${row.label} · ${metricDefs[metricIndex].label}: ${value.toFixed(2)}%`}</title></g>;
                })}
                <text x={center} y={height - bottom + 27} textAnchor="middle" className="vertical-chart-label">
                  <tspan x={center}>{firstLine}</tspan>
                  {secondLine && <tspan x={center} dy="17">{secondLine}</tspan>}
                </text>
              </g>;
            })}
            <line x1={left} y1={top + plotHeight} x2={width - right} y2={top + plotHeight} className="vertical-chart-axis" />
          </svg>
        </div>
      </>}
    </section>
  );
}

function ModelComparisonVisuals({ data }) {
  const successful = data.models.filter((model) => model.status === 'ok');
  const failed = data.models.length - successful.length;
  const [metricKey, setMetricKey] = useState('f1');
  const metricLabel = COMPARISON_METRICS.find(([key]) => key === metricKey)?.[1] || metricKey;
  const metricsItems = successful
    .map((model) => {
      const raw = model.metrics?.[metricKey]
        ?? (metricKey === 'recall' ? model.metrics?.tpr : metricKey === 'tpr' ? model.metrics?.recall : null);
      return raw == null ? null : { label: MODEL_SHORT[model.model] || model.model, value: Number(raw) * 100 };
    })
    .filter(Boolean);
  const threatItems = successful.map((model) => ({ label: MODEL_SHORT[model.model] || model.model, value: Number(model.threats || 0) }));
  const runtimeItems = successful.map((model) => ({ label: MODEL_SHORT[model.model] || model.model, value: Number(model.seconds || 0) }));
  const rateItems = successful.map((model) => ({ label: MODEL_SHORT[model.model] || model.model, value: Number(model.threat_rate || 0) }));
  const agreement = data.agreement;
  const agreementRecords = agreement
    ? Number(agreement.unanimous_threat || 0) + Number(agreement.split || 0) + Number(agreement.unanimous_normal || 0)
    : 0;

  return (
    <section className="comparison-visuals">
      <div className="section-intro comparison-intro">
        <div>
          <span className="eyebrow">VISUAL MODEL BENCHMARK</span>
          <h3>Model comparison dashboard</h3>
          <p>Large vertical charts make detection volume, evaluation quality and model speed easier to compare.</p>
        </div>
        <span className="tag">{successful.length} / {data.models.length} successful</span>
      </div>

      <div className="viz-grid viz-grid--two comparison-summary-grid">
        <DonutChart
          title="Model execution status"
          description="Models that completed or failed in this comparison."
          data={[{ label: 'Completed', value: successful.length }, { label: 'Failed', value: failed }]}
          centerValue={`${successful.length}/${data.models.length}`}
          centerLabel="Models"
        />
        {agreement ? (
          <DonutChart
            title="Cross-model agreement"
            description="How predictions align across the same input records."
            data={[
              { label: 'All models: threat', value: Number(agreement.unanimous_threat || 0) },
              { label: 'Models disagree', value: Number(agreement.split || 0) },
              { label: 'All models: normal', value: Number(agreement.unanimous_normal || 0) },
            ]}
            centerValue={num(agreementRecords)}
            centerLabel="Records"
          />
        ) : (
          <section className="viz-card comparison-summary-note">
            <h3>Cross-model agreement</h3>
            <p>Agreement statistics were not returned for this comparison.</p>
          </section>
        )}
      </div>

      <VerticalBarChart
        title="Threat detections by model"
        description="Number of CSV records each successful model classified as threats. A larger count is not automatically better; review false positives and ground-truth metrics."
        items={threatItems}
        valueFormatter={num}
      />

      <VerticalBarChart
        title="Threat rate by model"
        description="Percentage of uploaded records classified as threats by each model."
        items={rateItems}
        maxValue={100}
        valueFormatter={(value) => `${Number(value).toFixed(2)}%`}
      />

      <GroupedMetricBars models={successful} />

      <VerticalBarChart
        title={`${metricLabel} by model`}
        description="Select a metric to compare the values returned by the backend. These scores are shown only when the uploaded CSV includes usable ground-truth labels."
        items={metricsItems}
        maxValue={100}
        valueFormatter={(value) => `${Number(value).toFixed(2)}%`}
        emptyText={`No ${metricLabel} values were returned. Upload labelled test data to compare evaluation scores.`}
        headerExtra={(
          <label className="metric-select-wrap">
            <span>Metric</span>
            <select className="field-input select-sm" value={metricKey} onChange={(event) => setMetricKey(event.target.value)} aria-label="Choose evaluation metric">
              {COMPARISON_METRICS.map(([key, label]) => <option key={key} value={key}>{label}</option>)}
            </select>
          </label>
        )}
      />

      <VerticalBarChart
        title="Execution time by model"
        description="Elapsed inference time reported by the backend, in seconds. Lower values indicate faster execution for this run."
        items={runtimeItems}
        valueFormatter={(value) => `${Number(value).toFixed(2)} s`}
      />
    </section>
  );
}

function ConsensusRecordsPanel({ data }) {
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState(null);
  const consensus = data.consensus || {};
  const groups = [
    { key: 'threat', title: 'Threat records', badge: 'ATTACK MAJORITY', records: data.threat_records || [], total: Number(consensus.attack_majority_records || 0) },
    { key: 'review', title: 'Review records', badge: 'TIED VOTE', records: data.review_records || [], total: Number(consensus.tie_records || 0) },
    { key: 'normal', title: 'Normal records', badge: 'NORMAL MAJORITY', records: data.normal_records || [], total: Number(consensus.normal_majority_records || 0) },
  ];
  const matches = (item) => {
    if (!query.trim()) return true;
    const content = [item.row, item.decision, item.actual_label, (item.models_voting_attack || []).join(' '),
      (item.models_voting_normal || []).join(' '), JSON.stringify(item.record || {})].join(' ').toLowerCase();
    return content.includes(query.trim().toLowerCase());
  };
  const exportGroup = (group, rows) => {
    if (!rows.length) return;
    const features = [...new Set(rows.flatMap((item) => Object.keys(item.record || {})))];
    const headers = ['csv_row', 'decision', 'attack_votes', 'normal_votes', 'models_compared', 'agreement_pct',
      'models_voting_attack', 'models_voting_normal', 'actual_label', ...features];
    const output = rows.map((item) => [item.row, item.decision, item.attack_votes, item.normal_votes, item.models_compared,
      item.agreement_pct, (item.models_voting_attack || []).join('; '), (item.models_voting_normal || []).join('; '),
      item.actual_label ?? '', ...features.map((feature) => item.record?.[feature] ?? '')]);
    downloadText(`ai-siem-${group.key}-consensus-records.csv`, [headers, ...output].map((row) => row.map(csvCell).join(',')).join('\r\n'), 'text/csv;charset=utf-8');
  };
  // Render the inspector directly under document.body. The dashboard tab panel
  // animates with transform and the feed container clips overflow; rendering a
  // fixed modal inside that subtree can trap it behind the backdrop or clip it.
  useEffect(() => {
    if (!selected) return undefined;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const onKeyDown = (event) => {
      if (event.key === 'Escape') setSelected(null);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.body.style.overflow = previousOverflow;
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [selected]);

  const selectedVotes = useMemo(() => {
    if (!selected) return {};
    if (selected.model_votes && Object.keys(selected.model_votes).length) return selected.model_votes;
    const fallback = {};
    (selected.models_voting_attack || []).forEach((model) => { fallback[model] = 'Attack'; });
    (selected.models_voting_normal || []).forEach((model) => { fallback[model] = 'Normal'; });
    return fallback;
  }, [selected]);

  const inspector = selected && typeof document !== 'undefined'
    ? createPortal(
      <div
        className="consensus-inspector-overlay"
        role="presentation"
        onMouseDown={(event) => {
          if (event.target === event.currentTarget) setSelected(null);
        }}
      >
        <section
          className="consensus-inspector-modal"
          role="dialog"
          aria-modal="true"
          aria-labelledby="consensus-record-title"
          onMouseDown={(event) => event.stopPropagation()}
        >
          <header className="consensus-inspector-head">
            <div>
              <span className="eyebrow">ROW-LEVEL INSPECTION</span>
              <h3 id="consensus-record-title">Traffic record inspection</h3>
              <p>CSV row #{num(selected.row)} · {String(selected.decision || '').replaceAll('_', ' ')}</p>
            </div>
            <button type="button" className="consensus-inspector-close" onClick={() => setSelected(null)} aria-label="Close inspection">×</button>
          </header>

          <div className="consensus-inspector-content">
            <div className="consensus-inspector-summary-grid">
              <div><span>Attack votes</span><strong className="is-attack">{num(selected.attack_votes)}</strong></div>
              <div><span>Normal votes</span><strong className="is-normal">{num(selected.normal_votes)}</strong></div>
              <div><span>Models compared</span><strong>{num(selected.models_compared)}</strong></div>
              <div><span>Agreement</span><strong>{Number(selected.agreement_pct || 0).toFixed(2)}%</strong></div>
            </div>

            <section className="consensus-inspector-section">
              <h4>Individual model votes</h4>
              <div className="consensus-inspector-votes">
                {Object.entries(selectedVotes).map(([model, vote]) => (
                  <span key={model} className={`vote-chip ${String(vote).toLowerCase() === 'attack' ? 'vote-chip--attack' : 'vote-chip--normal'}`}>
                    <b>{MODEL_SHORT[model] || model}</b><span>{String(vote)}</span>
                  </span>
                ))}
                {!Object.keys(selectedVotes).length && <p className="note">Individual model votes were not returned for this record.</p>}
              </div>
            </section>

            <section className="consensus-inspector-section">
              <h4>Original CSV features <span className="feature-count">{Object.keys(selected.record || {}).length} fields</span></h4>
              {Object.keys(selected.record || {}).length ? (
                <div className="consensus-inspector-feature-grid">
                  {Object.entries(selected.record || {}).map(([key, value]) => (
                    <div className="consensus-inspector-feature" key={key}>
                      <span>{key}</span>
                      <b>{value == null ? '—' : typeof value === 'object' ? JSON.stringify(value) : String(value)}</b>
                    </div>
                  ))}
                </div>
              ) : <p className="note">Original CSV feature values were not returned for this record.</p>}
            </section>

            <div className="consensus-inspector-actual-label">
              <span>Ground-truth label</span>
              <strong>{safeText(selected.actual_label)}</strong>
            </div>
            <p className="consensus-inspector-note">A model consensus is a screening signal, not proof that traffic is malicious or safe. Validate with labelled data and analyst investigation.</p>
          </div>
        </section>
      </div>,
      document.body
    )
    : null;

  return (
    <section className="consensus-records-panel">
      <div className="section-intro"><div><span className="eyebrow">ROW-LEVEL INSPECTION</span><h3>Consensus classification of individual CSV records</h3><p>Search the returned record preview and inspect each model's vote and original CSV features.</p></div>
        <input className="search-input" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search row, IP, port, model…" aria-label="Search consensus records" />
      </div>
      {groups.map((group) => {
        const rows = group.records.filter(matches);
        return <section className={`consensus-record-group consensus-record-group--${group.key}`} key={group.key}>
          <div className="consensus-record-group-head"><div><h4>{group.title} <span className="consensus-group-badge">{group.badge}</span></h4>
            <p>{group.key === 'threat' ? 'More than half of the successful models voted Attack.' : group.key === 'review' ? 'Exactly half of the successful models voted Attack; these records need manual review.' : 'More than half of the successful models voted Normal.'}</p></div>
            <strong className="consensus-group-count">{num(group.total)} records</strong></div>
          {group.total > group.records.length && <p className="consensus-preview-note">Showing {num(group.records.length)} returned preview rows out of {num(group.total)} total records.</p>}
          {!rows.length ? <div className="empty"><strong>{group.total ? 'No matching loaded rows' : 'No records in this category'}</strong><span>{group.total ? 'Try another search phrase.' : 'No CSV rows matched this voting category.'}</span></div> : <>
            <div className="table-wrap"><table className="data-table"><thead><tr><th>CSV row</th><th>Attack votes</th><th>Normal votes</th><th>Agreement</th><th>Decision</th><th>Actual label</th><th>Inspect</th></tr></thead><tbody>{rows.map((item) => <tr key={`${group.key}-${item.row}`}>
              <td><strong>#{num(item.row)}</strong></td><td><span className="consensus-vote-number is-attack">{item.attack_votes}/{item.models_compared}</span></td><td><span className="consensus-vote-number is-normal">{item.normal_votes}/{item.models_compared}</span></td><td>{Number(item.agreement_pct || 0).toFixed(1)}%</td>
              <td><span className={`consensus-outcome-pill ${group.key === 'threat' ? 'is-threat' : group.key === 'review' ? 'is-review' : 'is-normal'}`}>{String(item.decision || group.key).replaceAll('_', ' ')}</span></td><td>{safeText(item.actual_label)}</td><td><button type="button" className="btn-ghost" onClick={() => setSelected(item)}>Inspect</button></td>
            </tr>)}</tbody></table></div>
            <button type="button" className="btn-ghost btn-ghost--accent consensus-group-export" onClick={() => exportGroup(group, rows)}>Export loaded group CSV</button>
          </>}
        </section>;
      })}
      {inspector}
    </section>
  );
}

function UniversalDataIntelligence({
  file,
  report,
  loading,
  detecting,
  error,
  modelType,
  mappingsConfirmed,
  onMappingsConfirmedChange,
  onAnalyze,
  onFileChange,
  onClearFile,
  onDetectThreats,
}) {
  const [isDragging, setIsDragging] = useState(false);
  const [selectedDataset, setSelectedDataset] = useState('');
  const comparisons = report?.comparisons || [];
  const bestMatch = report?.best_match || null;
  const availableComparisons = comparisons.filter((item) => item.available !== false);
  const selectedComparison = availableComparisons.find((item) => item.dataset === selectedDataset)
    || availableComparisons.find((item) => item.dataset === bestMatch?.dataset)
    || availableComparisons[0]
    || null;
  const selectedSummary = selectedComparison?.summary || {};
  const hasAliasSuggestions = Number(selectedSummary.alias_suggestions || 0) > 0;
  const canDetect = Boolean(selectedComparison?.inference_ready)
    && (!hasAliasSuggestions || mappingsConfirmed)
    && !detecting;

  useEffect(() => {
    if (bestMatch?.dataset) setSelectedDataset(bestMatch.dataset);
  }, [bestMatch?.dataset]);

  const statusLabel = (item) => {
    if (item?.available === false) return 'Schema unavailable';
    const status = item?.summary?.compatibility_status;
    return ({
      direct_schema_match: 'Direct schema match',
      adapter_ready: 'Adapter ready after confirmation',
      partially_compatible: 'Partially compatible',
      type_or_mapping_review: 'Mapping / type review',
      incompatible: 'Incompatible schema',
    })[status] || 'Analyzed';
  };
  const statusClass = (item) => {
    if (item?.available === false || !item?.inference_ready) return 'is-partial';
    return item?.requires_alias_confirmation ? 'is-review' : 'is-ready';
  };
  const matchLabel = (status) => ({
    exact: 'Exact match',
    normalized: 'Normalized',
    alias_suggestion: 'Curated alias',
    fuzzy_suggestion: 'Fuzzy suggestion',
    missing: 'Missing',
  }[status] || status || 'Unknown');
  const acceptDroppedFile = (event) => {
    event.preventDefault();
    setIsDragging(false);
    const dropped = event.dataTransfer?.files?.[0];
    if (dropped) onFileChange(dropped);
  };

  return (
    <div className="universal-view">
      <section className="universal-hero">
        <div className="universal-hero-copy">
          <span className="eyebrow">UNIVERSAL DATA INTELLIGENCE</span>
          <h2>Automatic company dataset matching</h2>
          <p>Compares your company CSV with NSL-KDD, CICIDS2017 and UNSW-NB15, then identifies the strongest compatible model schema.</p>
        </div>
        <div className="universal-hero-art" aria-hidden="true">
          <span className="universal-art-file">CSV</span><i>→</i><b>AI</b>
        </div>
      </section>

      <section className="universal-upload-card">
        <div
          className={`universal-dropzone ${isDragging ? 'is-dragging' : ''} ${file ? 'has-file' : ''}`}
          onDragEnter={(event) => { event.preventDefault(); setIsDragging(true); }}
          onDragOver={(event) => { event.preventDefault(); setIsDragging(true); }}
          onDragLeave={(event) => { if (!event.currentTarget.contains(event.relatedTarget)) setIsDragging(false); }}
          onDrop={acceptDroppedFile}
        >
          <input
            id="universal-company-csv"
            className="universal-file-input"
            type="file"
            accept=".csv,text/csv,application/vnd.ms-excel"
            onChange={(event) => {
              const selected = event.target.files?.[0];
              if (selected) onFileChange(selected);
              event.target.value = '';
            }}
            aria-label="Choose company CSV file"
          />
          <label className="universal-dropzone-label" htmlFor="universal-company-csv">
            <span className="universal-upload-icon" aria-hidden="true">
              <svg viewBox="0 0 24 24"><path d="M12 15V4m0 0L7.5 8.5M12 4l4.5 4.5M5 14.5v4A1.5 1.5 0 006.5 20h11a1.5 1.5 0 001.5-1.5v-4" /></svg>
            </span>
            <span className="universal-dropzone-text">
              <strong>{file ? 'Change company CSV' : 'Choose a company CSV file'}</strong>
              <small>Browse your computer or drag and drop a .csv file here · Up to {MAX_UPLOAD_MB} MB</small>
            </span>
            <span className="universal-browse-button">Browse files</span>
          </label>
        </div>
        <div className="universal-upload-footer">
          <div className="universal-file-details">
            <span className="universal-file-status-dot" />
            <div>
              <strong>{file ? file.name : 'No file selected'}</strong>
              <small>{file ? `${formatBytes(file.size)} · Will be compared against all three trained schemas` : 'CSV files only · Three-dataset compatibility check'}</small>
            </div>
          </div>
          <div className="universal-upload-actions">
            {file && <button type="button" className="btn-ghost universal-clear-button" onClick={onClearFile} disabled={loading || detecting}>Remove</button>}
            <button type="button" className="scan-btn universal-analyze-button" onClick={onAnalyze} disabled={!file || loading || detecting}>
              {loading && <span className="spinner" aria-hidden="true" />}
              {loading ? 'Comparing datasets…' : 'Compare all datasets'}
            </button>
          </div>
        </div>
      </section>

      {error && <div className="alert-error" role="alert"><strong>Analysis error:</strong> {error}</div>}
      {loading && <div className="universal-loading"><span className="spinner" /> Profiling the CSV and comparing it with all three saved schemas…</div>}

      {!report && !loading && !error && (
        <div className="universal-empty-state">
          <div className="universal-empty-icon" aria-hidden="true">⌁</div>
          <strong>Ready to compare your company data</strong>
          <span>Upload a company CSV. The system will rank NSL-KDD, CICIDS2017 and UNSW-NB15 by feature compatibility.</span>
        </div>
      )}

      {report && <>
        <section className={`universal-status-banner ${bestMatch?.inference_ready ? 'is-ready' : 'is-partial'}`}>
          <div>
            <span className="eyebrow">BEST SCHEMA CANDIDATE</span>
            <strong>{bestMatch?.dataset_label || 'No matching schema available'}</strong>
            <p>{bestMatch?.explanation || 'No saved dataset schema could be compared. Check backend model artifacts.'}</p>
            <small className="universal-ranking-note">Schema coverage is not model accuracy or a guarantee of threat-detection quality.</small>
          </div>
          <div className="universal-coverage">
            <strong>{Number(bestMatch?.potential_coverage_pct || 0).toFixed(1)}%</strong>
            <span>potential feature coverage</span>
            <small>{Number(bestMatch?.verified_coverage_pct || 0).toFixed(1)}% type-checked mappings</small>
          </div>
        </section>

        <section className="universal-section-card universal-ranking-section">
          <div className="universal-section-heading">
            <div><h3>Compare all trained dataset schemas</h3><p>Select a dataset card to inspect its mapping report. The recommended candidate is highlighted.</p></div>
            <span className="tag">{availableComparisons.length} / 3 schemas available</span>
          </div>
          <div className="universal-dataset-grid">
            {comparisons.map((item) => {
              const summary = item.summary || {};
              const selected = selectedComparison?.dataset === item.dataset;
              const recommended = item.dataset === bestMatch?.dataset;
              return (
                <button
                  type="button"
                  key={item.dataset}
                  className={`universal-dataset-card ${selected ? 'is-selected' : ''} ${recommended ? 'is-recommended' : ''} ${item.available === false ? 'is-unavailable' : ''}`}
                  onClick={() => { setSelectedDataset(item.dataset); onMappingsConfirmedChange(false); }}
                  disabled={item.available === false}
                  aria-pressed={selected}
                >
                  <span className="universal-dataset-card-top"><strong>{item.dataset_label || item.dataset}</strong>{recommended && <em>Best match</em>}</span>
                  {item.available === false ? (
                    <><strong className="universal-dataset-score">—</strong><span className="universal-dataset-caption">Schema unavailable</span><small>{item.error}</small></>
                  ) : (
                    <>
                      <strong className="universal-dataset-score">{Number(summary.potential_coverage_pct || 0).toFixed(1)}%</strong>
                      <span className="universal-dataset-caption">potential feature coverage</span>
                      <div className="universal-dataset-progress"><i style={{ width: `${Math.max(0, Math.min(100, Number(summary.potential_coverage_pct || 0)))}%` }} /></div>
                      <div className="universal-dataset-card-stats"><span>{num(summary.verified_mappings)} mapped</span><span>{num(summary.missing_features)} missing</span></div>
                      <small className={item.inference_ready ? 'is-ready-text' : 'is-review-text'}>{item.inference_ready ? (item.requires_alias_confirmation ? 'Ready after alias confirmation' : 'Ready for inference') : statusLabel(item)}</small>
                    </>
                  )}
                </button>
              );
            })}
          </div>
        </section>

        {selectedComparison && selectedComparison.available !== false && <>
          <section className={`universal-status-banner ${statusClass(selectedComparison)}`}>
            <div>
              <span className="eyebrow">SELECTED DATASET</span>
              <strong>{selectedComparison.dataset_label} · {statusLabel(selectedComparison)}</strong>
              <p>{selectedSummary.explanation}</p>
            </div>
            <div className="universal-coverage">
              <strong>{Number(selectedSummary.potential_coverage_pct || 0).toFixed(1)}%</strong>
              <span>potential coverage</span>
              <small>{num(selectedSummary.verified_mappings)} / {num(selectedSummary.expected_feature_count)} type-checked</small>
            </div>
          </section>

          <div className="universal-stat-grid">
            <div className="universal-stat"><span>Company features</span><strong>{num(selectedSummary.uploaded_feature_count)}</strong></div>
            <div className="universal-stat"><span>Expected model features</span><strong>{num(selectedSummary.expected_feature_count)}</strong></div>
            <div className="universal-stat universal-stat--good"><span>Exact / normalized</span><strong>{num(Number(selectedSummary.exact_matches || 0) + Number(selectedSummary.normalized_matches || 0))}</strong></div>
            <div className="universal-stat universal-stat--review"><span>Curated alias suggestions</span><strong>{num(selectedSummary.alias_suggestions)}</strong></div>
            <div className="universal-stat universal-stat--bad"><span>Missing expected</span><strong>{num(selectedSummary.missing_features)}</strong></div>
            <div className="universal-stat universal-stat--review"><span>Type issues</span><strong>{num(Number(selectedSummary.type_mismatches || 0) + Number(selectedSummary.type_reviews || 0))}</strong></div>
            <div className="universal-stat"><span>Unmatched company columns</span><strong>{num(selectedSummary.unmatched_company_columns)}</strong></div>
          </div>

          <section className="universal-section-card">
            <div className="universal-section-heading">
              <div><h3>Expected feature mapping · {selectedComparison.dataset_label}</h3><p>Exact and normalized matches are identified by name. Curated aliases require your review. Fuzzy matches are never used for inference.</p></div>
              <span className="tag">{selectedComparison.feature_mappings?.length || 0} features</span>
            </div>
            <div className="table-wrap universal-table-wrap">
              <table className="data-table universal-mapping-table">
                <thead><tr><th>Expected model feature</th><th>Expected type</th><th>Company column</th><th>Observed type</th><th>Match result</th><th>Type check</th></tr></thead>
                <tbody>{(selectedComparison.feature_mappings || []).map((item) => (
                  <tr key={item.expected_feature}>
                    <td><strong>{item.expected_feature}</strong></td>
                    <td>{item.expected_type}</td>
                    <td title={item.reason || ''}>{item.source_column || '—'}{item.alternative_columns?.length > 0 && <small className="universal-alternatives">Also: {item.alternative_columns.join(', ')}</small>}</td>
                    <td>{item.observed_type || '—'}</td>
                    <td title={item.reason || ''}><span className={`universal-match-pill universal-match-pill--${item.match_status}`}>{matchLabel(item.match_status)}</span></td>
                    <td><span className={`universal-type-pill universal-type-pill--${item.type_status || 'not_checked'}`}>{({ compatible: 'Compatible', review: 'Review values', mismatch: 'Mismatch', not_checked: 'Not checked' })[item.type_status] || 'Not checked'}</span></td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          </section>

          <section className="universal-section-card">
            <div className="universal-section-heading"><div><h3>Unmatched company features</h3><p>Additional company columns are preserved for investigation and are not passed into the trained model.</p></div><span className="tag">{num(selectedComparison.unmatched_company_columns?.length)} columns</span></div>
            {!selectedComparison.unmatched_company_columns?.length ? <div className="universal-no-unknown">All company columns were considered in the feature mapping report.</div> : (
              <div className="table-wrap universal-table-wrap"><table className="data-table universal-unknown-table"><thead><tr><th>Company column</th><th>Detected type</th><th>Unique values</th><th>Missing</th><th>Example values</th><th>Profile hint</th></tr></thead><tbody>
                {selectedComparison.unmatched_company_columns.map((item) => <tr key={item.column}><td><strong>{item.column}</strong></td><td>{item.value_kind}</td><td>{num(item.unique_count)}</td><td>{Number(item.missing_pct || 0).toFixed(1)}%</td><td className="universal-samples">{(item.sample_values || []).map(safeText).join(', ') || '—'}</td><td>{item.identifier_like ? 'Identifier-like' : item.datetime_like ? 'Time-like' : item.value_kind === 'numeric' ? 'Numeric-like' : 'Categorical-like'}</td></tr>)}
              </tbody></table></div>
            )}
          </section>

          {selectedComparison.inference_ready && <section className="universal-detect-card">
            <div className="universal-detect-copy">
              <span className="eyebrow">MODEL INFERENCE</span>
              <h3>Run threat detection using {selectedComparison.dataset_label}</h3>
              <p>Detection model selected in Scan Setup: <strong>{MODEL_SHORT[modelType] || modelType}</strong>. The adapter reorders and renames validated input columns while preserving the saved preprocessing pipeline.</p>
            </div>
            {hasAliasSuggestions && <label className="universal-confirm-aliases"><input type="checkbox" checked={mappingsConfirmed} onChange={(event) => onMappingsConfirmedChange(event.target.checked)} /><span>I reviewed the curated alias suggestions and confirm their feature meanings, directions and units.</span></label>}
            <button type="button" className="scan-btn universal-detect-button" disabled={!canDetect} onClick={() => onDetectThreats(selectedComparison.dataset)}>
              {detecting && <span className="spinner" aria-hidden="true" />}
              {detecting ? 'Running threat detection…' : `Run ${MODEL_SHORT[modelType] || modelType} threat detection`}
            </button>
          </section>}
          {!selectedComparison.inference_ready && <div className="universal-safety-note"><strong>Threat detection is blocked for this schema.</strong> {selectedComparison.blocking_reasons?.join(' ') || 'All required model inputs must be present, unambiguous and type-compatible. Do not fill missing fields with arbitrary zero values.'}</div>}
        </>}

        <div className="universal-safety-note"><strong>Important:</strong> Dataset ranking measures schema compatibility, not detection accuracy. The system runs a trained model only after required fields are mapped, types pass validation, and curated aliases are explicitly confirmed.</div>
      </>}
    </div>
  );
}

function CompareTable({ data }) {
  const consensus = data.consensus;
  const hasMetrics = data.models.some((model) => model.metrics);
  return (
    <>
      <div className="run-info"><span className="tag">{DATASET_SHORT[data.dataset] || data.dataset}</span><span className="tag">{data.file}</span><span className="tag">{num(data.total_records)} records</span></div>
      <ModelComparisonVisuals data={data} />
      {consensus && (
        <section className="consensus-panel">
          <div className="card-head"><div><h3 className="card-title">AI consensus detection</h3><p className="note note--flush">All successful models analyze the same CSV rows. Consensus is a screening signal, not ground-truth proof.</p></div><span className="tag tag-hot">{consensus.models_compared} models</span></div>
          <div className="consensus-grid">
            <div className="consensus-stat consensus-stat--confirmed"><span>Unanimous threats</span><strong>{num(consensus.unanimous_threats)}</strong></div>
            <div className="consensus-stat"><span>Majority-only threats</span><strong>{num(consensus.majority_only_threats)}</strong></div>
            <div className="consensus-stat"><span>All-model normal</span><strong>{num(consensus.unanimous_normal)}</strong></div>
            <div className="consensus-stat"><span>Split / review</span><strong>{num(consensus.records_requiring_review)}</strong></div>
            <div className="consensus-stat"><span>Tied votes</span><strong>{num(consensus.tie_records)}</strong></div>
            <div className="consensus-stat"><span>Majority agreement</span><strong>{consensus.average_majority_agreement_pct}%</strong></div>
          </div>
          {consensus.metrics_excluding_ties && <div className="consensus-metrics"><span>Consensus F1: <strong>{pct(consensus.metrics_excluding_ties.f1)}</strong></span><span>Consensus FPR: <strong>{pct(consensus.metrics_excluding_ties.fpr)}</strong></span><span>Evaluated rows: <strong>{num(consensus.metrics_excluding_ties.labelled_records)}</strong></span></div>}
          <p className="note">Individual consensus records, when returned by the API, are summarized here. Validate high-impact alerts using ground-truth labels and analyst investigation.</p>
        </section>
      )}
      <section className="viz-card model-results-table-card">
        <div className="viz-card-head"><div><h3>Detailed model results</h3><p>Exact values returned by the backend for this comparison.</p></div></div>
        <div className="table-wrap"><table className="data-table"><thead><tr><th>Model</th><th className="is-num">Threats</th><th className="is-num">Threat rate</th><th className="is-num">Time</th>{hasMetrics && <><th className="is-num">Accuracy</th><th className="is-num">Precision</th><th className="is-num">Recall</th><th className="is-num">F1</th><th className="is-num">FPR</th></> }<th className="is-num">Agreement</th><th>Status</th></tr></thead>
          <tbody>{data.models.map((model) => model.status === 'ok' ? (
            <tr key={model.model}><td><strong>{MODEL_SHORT[model.model] || model.model}</strong></td><td className="is-num">{num(model.threats)}</td><td className="is-num">{model.threat_rate}%</td><td className="is-num">{model.seconds}s</td>{hasMetrics && <><td className="is-num">{pct(model.metrics?.accuracy)}</td><td className="is-num">{pct(model.metrics?.precision)}</td><td className="is-num">{pct(model.metrics?.tpr ?? model.metrics?.recall)}</td><td className="is-num">{pct(model.metrics?.f1)}</td><td className="is-num">{pct(model.metrics?.fpr)}</td></>}<td className="is-num">{model.agrees_with_majority == null ? 'N/A' : `${model.agrees_with_majority}%`}</td><td><span className="status-pill status-pill--resolved">Completed</span></td></tr>
          ) : <tr key={model.model}><td>{MODEL_SHORT[model.model] || model.model}</td><td colSpan={hasMetrics ? 10 : 5} className="is-error">Could not run: {model.detail}</td></tr>)}</tbody></table></div>
      </section>
      {consensus && <ConsensusRecordsPanel data={data} />}
    </>
  );
}

/* ------------------------------- data tables ------------------------------ */
function HistoryTable({ history }) {
  return <div className="table-wrap"><table className="data-table"><thead><tr><th>Time</th><th>Dataset</th><th>Model</th><th>File</th><th className="is-num">Records</th><th className="is-num">Threats</th><th className="is-num">Threat rate</th><th className="is-num">Time</th></tr></thead><tbody>{history.map((item) => {
    const total = Number(item.total_records ?? item.total ?? 0); const threats = Number(item.detected_threats ?? item.threats ?? 0);
    const created = item.created_at ? new Date(item.created_at) : item.at ? new Date(item.at) : null;
    return <tr key={item.id}><td>{created && !Number.isNaN(created.getTime()) ? created.toLocaleString() : '—'}</td><td>{DATASET_SHORT[item.dataset] || item.dataset}</td><td>{MODEL_SHORT[item.model] || item.model}</td><td className="cell-file" title={item.filename || item.fileName}>{item.filename || item.fileName || '—'}</td><td className="is-num">{num(total)}</td><td className="is-num">{num(threats)}</td><td className="is-num">{total ? `${(100 * threats / total).toFixed(1)}%` : '0%'}</td><td className="is-num">{Number(item.elapsed_seconds || 0).toFixed(2)}s</td></tr>;
  })}</tbody></table></div>;
}
function AlertsTable({ alerts, onStatusChange, statusBusyId, onInspect }) {
  if (!alerts.length) return <div className="empty"><strong>No stored alerts</strong><span>Run a scan to create persistent alert records.</span></div>;
  return <div className="table-wrap"><table className="data-table"><thead><tr><th>Alert</th><th>Time</th><th>Dataset / model</th><th>CSV row</th><th>Severity</th><th className="is-num">Score</th><th>Source IP</th><th>Destination IP</th><th>Status</th><th>Update</th><th>Inspect</th></tr></thead><tbody>{alerts.map((alert) => <tr key={alert.id}><td>#{alert.id}</td><td>{new Date(alert.created_at).toLocaleString()}</td><td>{DATASET_SHORT[alert.dataset] || alert.dataset} / {MODEL_SHORT[alert.model] || alert.model}</td><td>#{alert.row_number}</td><td><SeverityBadge severity={alert.severity} /></td><td className="is-num">{Number(alert.model_score).toFixed(3)}</td><td>{alert.source_ip || '—'}</td><td>{alert.destination_ip || '—'}</td><td><span className={`status-pill status-pill--${alert.status}`}>{alert.status}</span></td><td><select className="field-input select-sm" value={alert.status} disabled={statusBusyId === alert.id} onChange={(event) => onStatusChange(alert.id, event.target.value)} aria-label={`Update alert ${alert.id} status`}><option value="new">New</option><option value="reviewed">Reviewed</option><option value="resolved">Resolved</option></select></td><td><button type="button" className="btn-ghost" onClick={() => onInspect(alert)}>Inspect</button></td></tr>)}</tbody></table></div>;
}

function ScanPipeline({ activeStage, complete }) {
  return (
    <section className={`scan-pipeline-panel ${complete ? 'is-complete' : ''}`} aria-live="polite">
      <div className="scan-pipeline-heading"><div><span className="eyebrow">LIVE SCAN WORKFLOW</span><h2>{complete ? 'Scan pipeline completed' : 'Processing your security logs'}</h2><p>{complete ? 'The scan response has been received and the results are ready.' : 'Follow the logical stages used by the AI-SIEM detection pipeline.'}</p></div><span className={`pipeline-state ${complete ? 'pipeline-state--done' : 'pipeline-state--running'}`}><i />{complete ? 'Completed' : 'In progress'}</span></div>
      <div className="scan-stage-track">{SCAN_STAGES.map((stage, index) => {
        const done = complete || index < activeStage; const active = !complete && index === activeStage;
        return <div className={`scan-stage ${done ? 'is-done' : ''} ${active ? 'is-active' : ''}`} key={stage.title}>
          <div className="scan-stage-marker">{done ? '✓' : String(index + 1).padStart(2, '0')}</div>
          <div className="scan-stage-copy"><strong>{stage.title}</strong><span>{stage.detail}</span><small>{done ? 'Completed' : active ? 'Processing now' : 'Waiting'}</small></div>
        </div>;
      })}</div>
      <p className="pipeline-disclaimer">Stage indicator is a guided visual workflow. The current FastAPI endpoint returns the final scan response rather than streaming exact per-stage progress events.</p>
    </section>
  );
}

/* -------------------------------- main app -------------------------------- */
export default function App() {
  const [dataset, setDataset] = useState('cicids2017');
  const [modelType, setModelType] = useState('fcnn');
  const [file, setFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [lastRun, setLastRun] = useState(null);
  const [error, setError] = useState(null);
  const [selectedThreat, setSelectedThreat] = useState(null);
  const [searchTerm, setSearchTerm] = useState('');
  const [toast, setToast] = useState(null);
  const [engine, setEngine] = useState('checking');
  const [tab, setTab] = useState('feed');
  const [sortKey, setSortKey] = useState('@score');
  const [sortDir, setSortDir] = useState('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [visibleCols, setVisibleCols] = useState(null);
  const [showColMenu, setShowColMenu] = useState(false);
  const [catCol, setCatCol] = useState(null);
  const [compareResult, setCompareResult] = useState(null);
  const [comparing, setComparing] = useState(false);
  const [compareError, setCompareError] = useState(null);
  const [history, setHistory] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [alertsLoading, setAlertsLoading] = useState(false);
  const [statusBusyId, setStatusBusyId] = useState(null);
  const [alertStatusFilter, setAlertStatusFilter] = useState('all');
  const [profile, setProfile] = useState(null);
  const [profileLoading, setProfileLoading] = useState(false);
  const [sevFilter, setSevFilter] = useState('all');
  const [schemaCheck, setSchemaCheck] = useState(null);
  const [backendOutdated, setBackendOutdated] = useState(false);
  const [scanStage, setScanStage] = useState(-1);
  const [scanComplete, setScanComplete] = useState(false);
  const [universalReport, setUniversalReport] = useState(null);
  const [universalLoading, setUniversalLoading] = useState(false);
  const [universalDetecting, setUniversalDetecting] = useState(false);
  const [universalMappingsConfirmed, setUniversalMappingsConfirmed] = useState(false);
  const [universalError, setUniversalError] = useState(null);
  const [companyFile, setCompanyFile] = useState(null);
  const [lastScanSourceFile, setLastScanSourceFile] = useState(null);

  const notify = useCallback((message) => {
    setToast(message);
    window.setTimeout(() => setToast(null), 3500);
  }, []);

  const checkEngine = useCallback(() => {
    setEngine('checking');
    axios.get(`${API_URL}/health`, { timeout: 70000 }).then(() => {
      setEngine('online');
      axios.get(`${API_URL}/`, { timeout: 15000 })
        .then((response) => setBackendOutdated(!String(response.data?.version || '').startsWith('4.')))
        .catch(() => setBackendOutdated(true));
    }).catch((requestError) => setEngine(requestError.response ? 'online' : 'offline'));
  }, []);

  const refreshHistory = useCallback(async () => {
    try { const response = await axios.get(`${API_URL}/history?limit=50`, { timeout: 30000 }); setHistory(response.data.items || []); }
    catch (requestError) { console.warn('[AI-SIEM] Could not load scan history:', requestError.message); }
  }, []);
  const refreshAlerts = useCallback(async () => {
    setAlertsLoading(true);
    try { const response = await axios.get(`${API_URL}/alerts?limit=250`, { timeout: 30000 }); setAlerts(response.data.items || []); }
    catch (requestError) { console.warn('[AI-SIEM] Could not load alerts:', requestError.message); }
    finally { setAlertsLoading(false); }
  }, []);

  useEffect(() => { checkEngine(); refreshHistory(); refreshAlerts(); }, [checkEngine, refreshHistory, refreshAlerts]);

  // The scan indicator advances through the documented logical stages while
  // /predict is running. Exact backend stage timings are not currently exposed.
  useEffect(() => {
    if (!loading) return undefined;
    setScanStage(0);
    setScanComplete(false);
    const timer = window.setInterval(() => setScanStage((current) => Math.min(current + 1, SCAN_STAGES.length - 2)), 4200);
    return () => window.clearInterval(timer);
  }, [loading]);
  useEffect(() => {
    if (!scanComplete) return undefined;
    const timer = window.setTimeout(() => { setScanComplete(false); setScanStage(-1); }, 2200);
    return () => window.clearTimeout(timer);
  }, [scanComplete]);

  // Dataset preflight profile.
  useEffect(() => {
    if (!file) { setProfile(null); return undefined; }
    let cancelled = false;
    const formData = new FormData(); formData.append('dataset', dataset); formData.append('file', file);
    setProfileLoading(true);
    axios.post(`${API_URL}/inspect`, formData, { timeout: 90000 })
      .then((response) => { if (!cancelled) setProfile(response.data); })
      .catch((requestError) => { if (!cancelled) setProfile({ error: errorMessage(requestError) }); })
      .finally(() => { if (!cancelled) setProfileLoading(false); });
    return () => { cancelled = true; };
  }, [file, dataset]);

  useEffect(() => {
    setUniversalReport(null);
    setUniversalError(null);
    setUniversalMappingsConfirmed(false);
  }, [companyFile]);

  // Compare the uploaded CSV header with the selected dataset schema.
  useEffect(() => {
    if (!file) { setSchemaCheck(null); return undefined; }
    let cancelled = false;
    (async () => {
      try {
        const [schemaResponse, header] = await Promise.all([
          axios.get(`${API_URL}/schema/${dataset}`, { timeout: 90000 }), readCsvHeader(file),
        ]);
        if (cancelled) return;
        const have = new Set(header);
        setSchemaCheck({ dataset, required: schemaResponse.data.required_columns.length, missing: schemaResponse.data.required_columns.filter((column) => !have.has(column)) });
      } catch { if (!cancelled) setSchemaCheck(null); }
    })();
    return () => { cancelled = true; };
  }, [file, dataset]);

  useEffect(() => {
    if (!selectedThreat && !showColMenu) return undefined;
    const handler = (event) => { if (event.key === 'Escape') { setSelectedThreat(null); setShowColMenu(false); } };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, [selectedThreat, showColMenu]);

  const handleFile = (event) => {
    const selected = event.target.files?.[0];
    if (!selected) return;
    if (!selected.name.toLowerCase().endsWith('.csv')) { setError('Only .csv files are supported. Export your security logs as CSV and try again.'); return; }
    if (selected.size > MAX_UPLOAD_MB * 1024 * 1024) { setError(`This file is ${formatBytes(selected.size)}. The upload limit is ${MAX_UPLOAD_MB} MB.`); return; }
    setError(null); setFile(selected); setLastScanSourceFile(null); setProfile(null); setResult(null); setCompareResult(null); setCompareError(null); setLastRun(null);
  };

  const handleScan = async (event) => {
    event.preventDefault();
    if (!file) { setError('Please upload a valid security log CSV file.'); return; }
    setLoading(true); setError(null); setResult(null); setSelectedThreat(null); setScanComplete(false);
    const formData = new FormData(); formData.append('dataset', dataset); formData.append('model_type', modelType); formData.append('file', file);
    try {
      const response = await axios.post(`${API_URL}/predict`, formData, { timeout: 600000 });
      const data = response.data;
      const hasScores = Array.isArray(data.threat_meta) && data.threat_meta.length > 0;
      setResult(data); setSearchTerm(''); setSevFilter('all'); setPage(1); setVisibleCols(null); setCatCol(null);
      setSortKey(hasScores ? '@score' : '@row'); setSortDir(hasScores ? 'desc' : 'asc');
      setLastRun({ dataset, model: modelType, fileName: file.name, scanId: data.scan_id });
      setLastScanSourceFile(file);
      setEngine('online'); setScanStage(SCAN_STAGES.length - 1); setScanComplete(true);
      await Promise.all([refreshHistory(), refreshAlerts()]);
      notify(`Scan #${data.scan_id} completed and saved to scan history.`);
    } catch (requestError) {
      console.error('[AI-SIEM] Prediction failed:', requestError);
      setError(requestError.response ? `Backend returned HTTP ${requestError.response.status}: ${typeof requestError.response.data?.detail === 'string' ? requestError.response.data.detail : JSON.stringify(requestError.response.data || {})}` : `Connection failed: ${requestError.message}. Request URL: ${requestError.config?.url || `${API_URL}/predict`}`);
      if (!requestError.response) setEngine('offline');
      setScanStage(-1);
    } finally { setLoading(false); }
  };

  const handleCompare = async () => {
    if (!file) { setCompareError('Upload a CSV log first, then run the comparison.'); return; }
    setComparing(true); setCompareError(null);
    const formData = new FormData(); formData.append('dataset', dataset); formData.append('file', file);
    try {
      const response = await axios.post(`${API_URL}/compare`, formData, { timeout: 1200000 });
      setCompareResult({ ...response.data, file: file.name }); notify('Model comparison completed.');
    } catch (requestError) {
      console.error('[AI-SIEM] Model comparison failed:', requestError);
      setCompareError(requestError.response ? `Backend returned HTTP ${requestError.response.status}: ${typeof requestError.response.data?.detail === 'string' ? requestError.response.data.detail : JSON.stringify(requestError.response.data || {})}` : `Connection failed: ${requestError.message}. Request URL: ${requestError.config?.url || `${API_URL}/compare`}`);
    } finally { setComparing(false); }
  };

  const handleUniversalFileChange = (selected) => {
    if (!selected) return;
    if (!selected.name.toLowerCase().endsWith('.csv')) {
      setUniversalError('Please choose a .csv file.');
      return;
    }
    if (selected.size > MAX_UPLOAD_MB * 1024 * 1024) {
      setUniversalError(`This file is ${formatBytes(selected.size)}. The upload limit is ${MAX_UPLOAD_MB} MB.`);
      return;
    }
    setCompanyFile(selected);
    setUniversalReport(null);
    setUniversalError(null);
    setUniversalMappingsConfirmed(false);
  };

  const handleUniversalClearFile = () => {
    setCompanyFile(null);
    setUniversalReport(null);
    setUniversalError(null);
    setUniversalMappingsConfirmed(false);
  };

  const handleUniversalAnalyze = async () => {
    if (!companyFile) {
      setUniversalError('Choose a company CSV file first.');
      return;
    }
    setUniversalLoading(true);
    setUniversalError(null);
    setUniversalReport(null);
    const formData = new FormData();
    formData.append('file', companyFile);
    try {
      const response = await axios.post(`${API_URL}/universal-inspect`, formData, { timeout: 240000 });
      setUniversalReport(response.data);
      setUniversalMappingsConfirmed(false);
      notify('Company CSV compared against all three trained dataset schemas.');
    } catch (requestError) {
      console.error('[AI-SIEM] Universal CSV analysis failed:', requestError);
      if (requestError.response?.status === 404) {
        setUniversalError(
          'The running API does not expose POST /universal-inspect. Replace main.py with the updated backend file, restart the same API service, and confirm the route appears in /docs.'
        );
      } else {
        setUniversalError(requestError.response
          ? `Backend returned HTTP ${requestError.response.status}: ${typeof requestError.response.data?.detail === 'string' ? requestError.response.data.detail : JSON.stringify(requestError.response.data || {})}`
          : `Connection failed: ${requestError.message}. Check that the backend at ${API_HOST} is running.`);
      }
    } finally {
      setUniversalLoading(false);
    }
  };

  const handleUniversalDetect = async (selectedDataset) => {
    if (!companyFile || !selectedDataset) {
      setUniversalError('Upload and analyze a company CSV before running threat detection.');
      return;
    }
    const comparison = universalReport?.comparisons?.find((item) => item.dataset === selectedDataset);
    if (!comparison?.inference_ready) {
      setUniversalError('This dataset does not have a complete, validated feature mapping. Select a compatible dataset before inference.');
      return;
    }
    if (comparison.requires_alias_confirmation && !universalMappingsConfirmed) {
      setUniversalError('Review and confirm the curated feature aliases before running inference.');
      return;
    }

    setUniversalDetecting(true);
    setLoading(true);
    setUniversalError(null);
    setError(null);
    setResult(null);
    setSelectedThreat(null);
    setScanComplete(false);
    const formData = new FormData();
    formData.append('dataset', selectedDataset);
    formData.append('model_type', modelType);
    formData.append('confirm_aliases', String(universalMappingsConfirmed));
    formData.append('file', companyFile);

    try {
      const response = await axios.post(`${API_URL}/universal-predict`, formData, { timeout: 600000 });
      const data = response.data;
      const hasScores = Array.isArray(data.threat_meta) && data.threat_meta.length > 0;
      setDataset(selectedDataset);
      setResult(data);
      setSearchTerm('');
      setSevFilter('all');
      setPage(1);
      setVisibleCols(null);
      setCatCol(null);
      setSortKey(hasScores ? '@score' : '@row');
      setSortDir(hasScores ? 'desc' : 'asc');
      setLastRun({ dataset: selectedDataset, model: modelType, fileName: companyFile.name, scanId: data.scan_id });
      setLastScanSourceFile(companyFile);
      setEngine('online');
      setScanStage(SCAN_STAGES.length - 1);
      setScanComplete(true);
      setTab('feed');
      await Promise.all([refreshHistory(), refreshAlerts()]);
      notify(`Company CSV scan #${data.scan_id} completed using ${DATASET_SHORT[selectedDataset] || selectedDataset}.`);
    } catch (requestError) {
      console.error('[AI-SIEM] Universal company threat scan failed:', requestError);
      setUniversalError(requestError.response
        ? `Backend returned HTTP ${requestError.response.status}: ${typeof requestError.response.data?.detail === 'string' ? requestError.response.data.detail : JSON.stringify(requestError.response.data || {})}`
        : `Connection failed: ${requestError.message}. Check that the backend at ${API_HOST} is running.`);
      if (!requestError.response) setEngine('offline');
      setScanStage(-1);
    } finally {
      setLoading(false);
      setUniversalDetecting(false);
    }
  };

  const threats = useMemo(() => {
    if (!result?.threat_details) return [];
    const meta = result.threat_meta || [];
    return result.threat_details.map((data, id) => ({ id, data, meta: meta[id] || null }));
  }, [result]);
  const hasMeta = threats.length > 0 && threats[0].meta !== null;
  const allCols = useMemo(() => threats.length ? Object.keys(threats[0].data) : [], [threats]);
  const defaultCols = useMemo(() => allCols.filter((column) => column !== 'predicted_status').slice(0, 3), [allCols]);
  const shownCols = visibleCols ? allCols.filter((column) => visibleCols.includes(column)) : defaultCols;
  const filteredThreats = useMemo(() => {
    const query = searchTerm.trim().toLowerCase();
    return threats.filter((threat) => {
      if (sevFilter !== 'all' && threat.meta?.severity !== sevFilter) return false;
      if (!query) return true;
      return Object.values(threat.data).some((value) => String(value).toLowerCase().includes(query)) || Boolean(threat.meta?.severity?.includes(query));
    });
  }, [threats, searchTerm, sevFilter]);
  const sortedThreats = useMemo(() => {
    const direction = sortDir === 'asc' ? 1 : -1;
    return [...filteredThreats].sort((a, b) => {
      let comparison;
      if (sortKey === '@row') comparison = a.id - b.id;
      else if (sortKey === '@score') comparison = compareValues(a.meta?.score, b.meta?.score);
      else if (sortKey === '@severity') comparison = (SEV_RANK[a.meta?.severity] || 0) - (SEV_RANK[b.meta?.severity] || 0) || compareValues(a.meta?.score, b.meta?.score);
      else comparison = compareValues(a.data[sortKey], b.data[sortKey]);
      return comparison * direction;
    });
  }, [filteredThreats, sortKey, sortDir]);
  const pageCount = Math.max(1, Math.ceil(sortedThreats.length / pageSize));
  const safePage = Math.min(page, pageCount);
  const pageRows = sortedThreats.slice((safePage - 1) * pageSize, safePage * pageSize);
  const rangeStart = sortedThreats.length ? (safePage - 1) * pageSize + 1 : 0;
  const rangeEnd = Math.min(safePage * pageSize, sortedThreats.length);
  const threatRate = useMemo(() => {
    if (!result?.summary) return 0;
    const total = Number(result.summary.total_records); const flagged = Number(result.summary.detected_threats);
    return total > 0 ? Math.min(100, flagged / total * 100) : 0;
  }, [result]);
  const analytics = useMemo(() => {
    if (!threats.length) return null;
    const severity = { high: 0, medium: 0, low: 0 };
    threats.forEach((threat) => { if (threat.meta && threat.meta.severity in severity) severity[threat.meta.severity] += 1; });
    return { severity, hasSeverity: severity.high + severity.medium + severity.low > 0, catCols: findCategoricalCols(threats, allCols), timeline: buildTimeline(threats, allCols) };
  }, [threats, allCols]);
  const severityTotals = result?.summary?.severity_counts || (analytics ? analytics.severity : null);
  const categoricalCols = analytics?.catCols || [];
  const activeCat = catCol && categoricalCols.includes(catCol) ? catCol : categoricalCols.find((column) => /attack|cat|proto|service|label|port|\bip\b|addr/i.test(column)) || categoricalCols[0] || null;
  const topList = useMemo(() => activeCat ? topCounts(threats, activeCat) : [], [threats, activeCat]);
  const busy = loading || comparing;
  const engineText = { checking: 'Checking API…', online: 'API online · models load on demand', offline: 'Backend offline' }[engine];

  const onSort = (key) => {
    setPage(1);
    if (key === sortKey) setSortDir((direction) => direction === 'asc' ? 'desc' : 'asc');
    else { setSortKey(key); setSortDir(key === '@score' || key === '@severity' ? 'desc' : 'asc'); }
  };
  const toggleCol = (column) => setVisibleCols((current) => {
    const base = current || defaultCols;
    return base.includes(column) ? base.filter((item) => item !== column) : [...base, column];
  });
  const exportRows = () => sortedThreats.map(({ id, data, meta }) => ({ row: meta?.row || id + 1, ...(meta ? { severity: meta.severity, model_score: meta.score, alert_id: meta.alert_id } : {}), ...data }));
  const exportName = () => {
    const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, '');
    const run = lastRun || { dataset, model: modelType };
    return `ai-siem-threats-${run.dataset}-${run.model}-${stamp}`;
  };
  const exportCsv = () => {
    const rows = exportRows(); if (!rows.length) return;
    const columns = Object.keys(rows[0]);
    const csv = [columns.map(csvCell).join(','), ...rows.map((row) => columns.map((column) => csvCell(row[column])).join(','))].join('\n');
    downloadText(`${exportName()}.csv`, csv, 'text/csv;charset=utf-8'); notify(`Exported ${num(rows.length)} threats as CSV.`);
  };
  const exportJson = () => {
    const rows = exportRows(); if (!rows.length) return;
    downloadText(`${exportName()}.json`, JSON.stringify(rows, null, 2), 'application/json'); notify(`Exported ${num(rows.length)} threats as JSON.`);
  };
  const exportFullScanCsv = async () => {
    const sourceFile = lastScanSourceFile || file;
    if (!sourceFile || !Array.isArray(result?.all_predictions)) { notify('Run a scan with the selected CSV before exporting the complete result.'); return; }
    try {
      const parsed = parseCsvDocument(await sourceFile.text());
      if (parsed.length < 2) throw new Error('The selected CSV has no data rows.');
      const headers = parsed[0]; const rows = parsed.slice(1);
      if (rows.length !== result.all_predictions.length) throw new Error(`CSV rows (${rows.length}) do not match predictions (${result.all_predictions.length}).`);
      const outputHeaders = [...headers, 'predicted_status', 'model_score'];
      const outputRows = rows.map((row, index) => [...headers.map((_, column) => row[column] ?? ''), result.all_predictions[index], result.all_scores?.[index] ?? '']);
      const csv = [outputHeaders, ...outputRows].map((row) => row.map(csvCell).join(',')).join('\r\n');
      downloadText(`${exportName()}-complete.csv`, csv, 'text/csv;charset=utf-8'); notify(`Exported all ${num(rows.length)} records with predictions.`);
    } catch (exportError) { setError(`Complete export failed: ${exportError.message}`); }
  };
  const handleAlertStatus = async (alertId, status) => {
    setStatusBusyId(alertId);
    try {
      await axios.patch(`${API_URL}/alerts/${alertId}`, { status }, { timeout: 30000 });
      await refreshAlerts();
      setSelectedThreat((current) => current && current.meta?.alert_id === alertId ? { ...current, meta: { ...current.meta, status } } : current);
      notify(`Alert #${alertId} marked ${status}.`);
    } catch (requestError) { setError(`Could not update alert status: ${errorMessage(requestError)}`); }
    finally { setStatusBusyId(null); }
  };
  const handleClearHistory = async () => {
    try { await axios.delete(`${API_URL}/history`, { timeout: 30000 }); await refreshHistory(); await refreshAlerts(); notify('Persistent scan history and alerts cleared.'); }
    catch (requestError) { setError(`Could not clear history: ${errorMessage(requestError)}`); }
  };
  const inspectAlert = (alert) => setSelectedThreat({
    id: alert.row_number - 1, data: alert.record || {},
    meta: { ...(alert.meta || {}), alert_id: alert.id, status: alert.status, row: alert.row_number, score: alert.model_score, severity: alert.severity,
      similarity_to_normal: alert.similarity_to_normal, similarity_to_reference: alert.similarity_to_normal,
      source_ip: alert.source_ip, destination_ip: alert.destination_ip,
      related_source_alerts: alert.related_source_alerts, related_destination_alerts: alert.related_destination_alerts,
      unusual_events: alert.unusual_events || [],
    },
  });

  return (
    <div className="siem">
      {toast && <div className="toast" role="status" aria-live="polite"><span className="toast-dot" /><span><strong>AI-SIEM:</strong> {toast}</span></div>}

      <header className="siem-header">
        <div className="brand">
          <svg className="brand-logo" viewBox="0 0 32 32" aria-hidden="true"><path d="M16 3l11 4v8c0 7-4.6 12.3-11 14C9.6 27.3 5 22 5 15V7z" /><path d="M11 16l3.5 3.5L21 12.5" /></svg>
          <div><h1 className="brand-title">AI-SIEM</h1><p className="brand-tagline">AI-driven Security Information and Event Management for intrusion detection</p></div>
        </div>
        <div className={`engine-status ${busy ? 'is-busy' : `is-${engine}`}`}><span className="engine-dot" /><span>{busy ? (loading ? 'Analyzing logs' : 'Comparing models') : engineText}</span>{!busy && engine === 'offline' && <button type="button" className="link-btn" onClick={checkEngine}>Retry</button>}</div>
      </header>

      {API_URL_MISSING && <div className="alert-warn" role="alert"><strong>API URL not set.</strong> This production build has no VITE_API_URL and is calling {API_HOST}. Configure VITE_API_URL and redeploy.</div>}
      {engine === 'online' && backendOutdated && <div className="alert-warn" role="alert"><strong>Backend version check:</strong> The root endpoint did not report a v4.x version. Confirm that the latest backend is deployed before scanning.</div>}

      {(loading || scanComplete) && <ScanPipeline activeStage={scanStage} complete={scanComplete} />}

      <main className="layout">
        <section className="panel controls" aria-labelledby="controls-title">
          <div className="panel-head"><h2 className="panel-title" id="controls-title">Scan setup</h2><span className="tag">v4.0 · M2</span></div>
          <form onSubmit={handleScan} className="scan-form">
            <div><label className="field-label" htmlFor="dataset">Target dataset</label><select id="dataset" className="field-input" value={dataset} onChange={(event) => setDataset(event.target.value)}>{DATASETS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}</select></div>
            <div><label className="field-label" htmlFor="model">Detection model</label><select id="model" className="field-input" value={modelType} onChange={(event) => setModelType(event.target.value)}>{MODELS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}</select></div>
            <div>
              <label className="field-label" htmlFor="logs">Security logs (CSV)</label>
              <div className={`dropzone ${file ? 'has-file' : ''}`}>
                <input id="logs" type="file" accept=".csv,text/csv,application/vnd.ms-excel" className="dropzone-input" onChange={handleFile} />
                <svg className="dropzone-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 16V4M7 9l5-5 5 5M4 16v3a1 1 0 001 1h14a1 1 0 001-1v-3" /></svg>
                {file ? <><span className="dropzone-file">{file.name}</span><span className="dropzone-meta">{formatBytes(file.size)}</span></> : <span>Drag a CSV log here or <span className="dropzone-link">browse</span><span className="dropzone-meta">CSV only, up to {MAX_UPLOAD_MB} MB</span></span>}
              </div>
              {schemaCheck?.dataset === dataset && schemaCheck.missing.length > 0 && <div className="alert-warn" role="alert"><strong>Columns missing.</strong> This file lacks {schemaCheck.missing.length} of {schemaCheck.required} required columns, such as {schemaCheck.missing.slice(0, 3).map((column) => `“${column}”`).join(', ')}. Check the dataset or file.</div>}
              {schemaCheck?.dataset === dataset && schemaCheck.missing.length === 0 && <p className="field-ok">All {schemaCheck.required} required columns found.</p>}
              {(profileLoading || profile) && <div className="profile-card"><div className="card-head"><h3 className="card-title">Dataset profile</h3><span className="tag">Pre-scan check</span></div>
                {profileLoading && <p className="note">Inspecting CSV structure and feature quality…</p>}{profile?.error && <p className="profile-error">{profile.error}</p>}
                {profile && !profile.error && <><div className="profile-grid"><div><span>Records</span><strong>{num(profile.total_records)}</strong></div><div><span>Columns</span><strong>{num(profile.total_columns)}</strong></div><div><span>Missing cells</span><strong>{num(profile.missing_cells)}</strong></div><div><span>Duplicates</span><strong>{num(profile.duplicate_rows)}</strong></div><div><span>Numeric</span><strong>{num(profile.numeric_features)}</strong></div><div><span>Categorical</span><strong>{num(profile.categorical_features)}</strong></div></div>
                  <p className={profile.schema_valid ? 'field-ok' : 'profile-error'}>{profile.schema_valid ? 'Dataset schema matches the selected model.' : `Schema mismatch: ${profile.missing_required_columns?.length || 0} required columns are missing.`}</p>
                  {profile.drift && <div className={`drift-card ${profile.drift.changed_feature_count > 0 ? 'drift-card--warning' : ''}`}><strong>Batch drift screening</strong>{!profile.drift.has_baseline ? <p>No previous successful scan exists for this dataset yet. The first scan creates the baseline.</p> : <><p>{profile.drift.message} {num(profile.drift.changed_feature_count)} of {num(profile.drift.features_checked)} numeric features crossed the screening threshold.</p>{profile.drift.changed_features?.length > 0 && <div className="chips">{profile.drift.changed_features.slice(0, 5).map((item) => <span className="chip" key={item.feature}>{item.feature}: {item.mean_shift_in_baseline_std}σ</span>)}</div>}<small>Heuristic comparison with the last successful scan; not proof of an attack or model degradation.</small></>}</div>}
                  {profile.preview_rows?.length > 0 && <details className="preview-details"><summary>Preview first {profile.preview_rows.length} rows</summary><div className="table-wrap preview-wrap"><table className="data-table"><thead><tr>{profile.preview_columns.map((column) => <th key={column}>{column}</th>)}</tr></thead><tbody>{profile.preview_rows.map((row, index) => <tr key={index}>{profile.preview_columns.map((column) => <td key={column}>{safeText(row[column])}</td>)}</tr>)}</tbody></table></div></details>}
                </>}
              </div>}
            </div>
            <button type="submit" disabled={loading || (schemaCheck?.dataset === dataset && schemaCheck.missing.length > 0)} className="scan-btn">{loading && <span className="spinner" aria-hidden="true" />}{loading ? 'Analyzing logs...' : 'Run threat scan'}</button>
          </form>
          {loading && <div className="progress" aria-live="polite"><div className="progress-track"><span className="progress-fill is-indeterminate" /></div><div className="progress-label"><span>Uploading CSV and analyzing logs…</span><span>{SCAN_STAGES[Math.max(0, scanStage)]?.title}</span></div></div>}
          {error && <div className="alert-error" role="alert"><strong>Error:</strong> {error}</div>}
          <div className="panel-foot"><span>Endpoint</span><span>{API_HOST}</span></div>
        </section>

        <div className="results">
          {result && <>
            <div className="stats">
              <div className="stat"><div><p className="stat-label">Total flow records</p><p className="stat-value">{num(result.summary.total_records)}</p></div></div>
              <div className="stat stat--green"><div><p className="stat-label">Normal traffic</p><p className="stat-value">{num(result.summary.normal_traffic)}</p></div></div>
              <div className="stat stat--magenta"><div><p className="stat-label">Threats flagged</p><p className="stat-value">{num(result.summary.detected_threats)}</p></div><div className="ring" style={{ '--pct': threatRate }} role="img" aria-label={`${threatRate.toFixed(1)} percent of records flagged`}><span className="ring-text">{threatRate.toFixed(1)}%</span></div></div>
              {result.summary.elapsed_seconds != null && <div className="stat stat--amber"><div><p className="stat-label">Scan time</p><p className="stat-value">{result.summary.elapsed_seconds}s</p></div></div>}
            </div>
            {lastRun && <div className="run-info"><span className="tag">{DATASET_SHORT[lastRun.dataset]}</span><span className="tag">{MODEL_SHORT[lastRun.model]}</span><span className="tag">{lastRun.fileName}</span>{lastRun.scanId && <span className="tag">Scan #{lastRun.scanId}</span>}<button type="button" className="btn-ghost btn-ghost--accent" onClick={exportFullScanCsv}>Export full scan CSV</button></div>}
          </>}
          <div className="pipeline-strip" aria-label="Detection workflow"><span>CSV ingestion</span><i>›</i><span>Validation &amp; cleaning</span><i>›</i><span>Event encoding / TF-IDF</span><i>›</i><span>Basepoint similarity</span><i>›</i><span>ANN + ML</span><i>›</i><span>SIEM alerts</span></div>
          <section className={`panel feed ${loading ? 'is-scanning' : ''}`}>
            <div className="tabs" role="tablist" aria-label="Dashboard views">{TABS.map(([key, label]) => <button key={key} type="button" role="tab" id={`tab-${key}`} aria-selected={tab === key} aria-controls={`panel-${key}`} className="tab" onClick={() => setTab(key)}>{label}</button>)}</div>

            {tab === 'feed' && <div role="tabpanel" id="panel-feed" aria-labelledby="tab-feed">
              {!result ? <div className="empty"><strong>{loading ? 'Analyzing your logs...' : 'No scan yet'}</strong><span>{loading ? 'The processing stages are shown above. Detected threats will appear when the scan finishes.' : 'Choose a dataset and model, upload a CSV log, then run the threat scan.'}</span></div> : threats.length === 0 ? <div className="empty empty--safe"><strong>No threats detected</strong><span>Zero malicious anomalies were returned for this batch.</span></div> : <>
                {result.summary.threats_truncated && <div className="banner" role="note">Showing the {num(result.summary.threats_returned)} highest-scoring threats out of {num(result.summary.detected_threats)}. The complete scan export includes every row with its prediction.</div>}
                <div className="toolbar"><div className="toolbar-actions"><span className="tag tag-hot">{num(sortedThreats.length)} flagged</span><input type="text" className="search-input" placeholder="Filter threats..." aria-label="Filter threats" value={searchTerm} onChange={(event) => { setSearchTerm(event.target.value); setPage(1); }} />
                  {hasMeta && analytics && <div className="seg-group" role="group" aria-label="Filter by severity">{['all', 'high', 'medium', 'low'].map((level) => <button key={level} type="button" className={`seg seg--${level} ${sevFilter === level ? 'is-active' : ''}`} aria-pressed={sevFilter === level} onClick={() => { setSevFilter(level); setPage(1); }}>{level === 'all' ? 'All' : level}<span className="seg-count">{level === 'all' ? num(threats.length) : num(analytics.severity[level])}</span></button>)}</div>}
                </div><div className="toolbar-actions"><div className="menu-wrap"><button type="button" className="btn-ghost" aria-expanded={showColMenu} onClick={() => setShowColMenu((visible) => !visible)}>Columns ({shownCols.length})</button>{showColMenu && <><div className="menu-scrim" onClick={() => setShowColMenu(false)} /><div className="menu" role="group" aria-label="Choose columns">{allCols.map((column) => <label key={column} className="menu-item"><input type="checkbox" checked={shownCols.includes(column)} onChange={() => toggleCol(column)} /><span>{column}</span></label>)}</div></>}</div><button type="button" className="btn-ghost" onClick={exportCsv}>Export CSV</button><button type="button" className="btn-ghost" onClick={exportJson}>Export threats JSON</button></div></div>
                {sortedThreats.length === 0 ? <div className="empty"><strong>No matches</strong><span>No threats match your filter. Try another keyword.</span></div> : <>
                  <div className="feed-scroll"><table className="threat-table"><thead><tr><SortHeader name="@row" label="Row" sortKey={sortKey} sortDir={sortDir} onSort={onSort} />{hasMeta ? <SortHeader name="@severity" label="Severity" sortKey={sortKey} sortDir={sortDir} onSort={onSort} /> : <th>Status</th>}{hasMeta && <SortHeader name="@score" label="Score" sortKey={sortKey} sortDir={sortDir} onSort={onSort} />}{shownCols.map((column) => <SortHeader key={column} name={column} label={column} sortKey={sortKey} sortDir={sortDir} onSort={onSort} />)}<th className="col-action">Action</th></tr></thead><tbody>{pageRows.map((threat) => <tr key={threat.id} className="threat-row" tabIndex={0} onClick={() => setSelectedThreat(threat)} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); setSelectedThreat(threat); } }}><td className="col-index">#{threat.meta?.row ?? threat.id + 1}</td><td><SeverityBadge severity={threat.meta?.severity} /></td>{hasMeta && <td className="col-score"><span className="score"><span className="score-bar"><i style={{ width: `${Math.max(0, Math.min(100, Number(threat.meta.score) * 100))}%` }} /></span>{Number(threat.meta.score).toFixed(3)}</span></td>}{shownCols.map((column) => <td key={column} className="col-attr" data-label={column} title={`${column}: ${threat.data[column]}`}>{safeText(threat.data[column])}</td>)}<td className="col-action"><button type="button" className="btn-ghost" onClick={(event) => { event.stopPropagation(); setSelectedThreat(threat); }}>Inspect</button></td></tr>)}</tbody></table></div>
                  <div className="pager"><span>{num(rangeStart)}–{num(rangeEnd)} of {num(sortedThreats.length)}</span><div className="pager-controls"><label htmlFor="page-size">Rows per page</label><select id="page-size" className="field-input select-sm" value={pageSize} onChange={(event) => { setPageSize(Number(event.target.value)); setPage(1); }}>{PAGE_SIZES.map((size) => <option key={size} value={size}>{size}</option>)}</select><button type="button" className="btn-ghost" disabled={safePage <= 1} onClick={() => setPage(safePage - 1)}>Previous</button><span>Page {safePage} of {pageCount}</span><button type="button" className="btn-ghost" disabled={safePage >= pageCount} onClick={() => setPage(safePage + 1)}>Next</button></div></div>
                </>}
              </>}
            </div>}

            {tab === 'analytics' && <div role="tabpanel" id="panel-analytics" aria-labelledby="tab-analytics">
              {!result ? <div className="empty"><strong>No data to chart</strong><span>Run a threat scan to see charts and evaluation metrics.</span></div> : <div className="analytics">
                {result.summary.threats_truncated && <div className="banner card--wide" role="note">Severity totals and the traffic donut cover all {num(result.summary.detected_threats)} threats. Attribute and time charts use the {num(result.summary.threats_returned)} returned threat rows.</div>}
                <div className="viz-grid viz-grid--two"><DonutChart title="Normal vs threat traffic" description="Share of all records in this scan." data={[{ label: 'Threats', value: result.summary.detected_threats }, { label: 'Normal traffic', value: result.summary.normal_traffic }]} centerValue={`${threatRate.toFixed(1)}%`} centerLabel="Threat rate" />
                  {severityTotals && <DonutChart title="Threat severity mix" description="Distribution of detected threats by severity." data={[{ label: 'High', value: severityTotals.high || 0 }, { label: 'Medium', value: severityTotals.medium || 0 }, { label: 'Low', value: severityTotals.low || 0 }]} centerValue={num(result.summary.detected_threats)} centerLabel="Threats" />}
                </div>
                {analytics?.hasSeverity && severityTotals && <HorizontalBarChart title="Threats by severity" description="Count of returned threats in each risk band." items={[{ label: 'High', value: severityTotals.high || 0 }, { label: 'Medium', value: severityTotals.medium || 0 }, { label: 'Low', value: severityTotals.low || 0 }]} valueFormatter={num} />}
                {categoricalCols.length > 0 && <section className="viz-card"><div className="viz-card-head"><div><h3>Most common values</h3><p>Top values among returned threat records.</p></div><select className="field-input select-sm" aria-label="Column to summarize" value={activeCat || ''} onChange={(event) => setCatCol(event.target.value)}>{categoricalCols.map((column) => <option key={column} value={column}>{column}</option>)}</select></div><BarList items={topList} /></section>}
                {analytics?.timeline && <section className="viz-card"><div className="viz-card-head"><div><h3>Threat volume over time</h3><p>Time field: {analytics.timeline.column}</p></div></div><div className="timeline" role="img" aria-label="Threat count over time">{analytics.timeline.counts.map((count, index) => <span key={index} title={`${count} threats`} style={{ height: `${count / Math.max(1, ...analytics.timeline.counts) * 100}%` }} />)}</div><div className="timeline-axis"><span>{new Date(analytics.timeline.min).toLocaleString()}</span><span>{new Date(analytics.timeline.max).toLocaleString()}</span></div></section>}
                <section className="viz-card"><div className="viz-card-head"><div><h3>Evaluation metrics</h3><p>Measured only when the uploaded CSV contains usable ground-truth labels.</p></div></div><EvaluationPanel metrics={result.metrics} /></section>
              </div>}
            </div>}

            {tab === 'compare' && <div role="tabpanel" id="panel-compare" aria-labelledby="tab-compare"><div className="toolbar compare-toolbar"><p className="note note--flush">Runs the uploaded CSV through all eight models on {DATASET_SHORT[dataset]}. Large files can take a few minutes.</p><button type="button" className="scan-btn scan-btn--inline" disabled={comparing || loading || !file} onClick={handleCompare}>{comparing && <span className="spinner" aria-hidden="true" />}{comparing ? 'Comparing models...' : 'Compare all models'}</button></div>{compareError && <div className="alert-error" role="alert"><strong>Error:</strong> {compareError}</div>}{compareResult ? <CompareTable data={compareResult} /> : !compareError && <div className="empty"><strong>{comparing ? 'Running every model...' : 'No comparison yet'}</strong><span>{comparing ? 'The charts and comparison table will appear when the backend responds.' : 'Upload a CSV, choose a dataset, then compare all models to see where they agree.'}</span></div>}</div>}

            {tab === 'universal' && <div role="tabpanel" id="panel-universal" aria-labelledby="tab-universal"><UniversalDataIntelligence file={companyFile} report={universalReport} loading={universalLoading} detecting={universalDetecting} error={universalError} modelType={modelType} mappingsConfirmed={universalMappingsConfirmed} onMappingsConfirmedChange={setUniversalMappingsConfirmed} onAnalyze={handleUniversalAnalyze} onFileChange={handleUniversalFileChange} onClearFile={handleUniversalClearFile} onDetectThreats={handleUniversalDetect} /></div>}

            {tab === 'architecture' && <div role="tabpanel" id="panel-architecture" aria-labelledby="tab-architecture" className="architecture-view">
              <div className="architecture-heading"><span className="tag">IMPLEMENTED ARCHITECTURE</span><h2>AI-SIEM processing pipeline</h2><p className="note">The stages below map the incoming CSV data to prediction, evaluation and SIEM operations.</p></div>
              <div className="architecture-flow">
                <article className="architecture-stage"><span className="stage-number">01</span><h3>Data ingestion</h3><p>CSV upload · dataset selection · header/schema validation · dataset preview</p><span className="stage-output">Output: validated flow records</span></article><div className="architecture-arrow">↓</div>
                <article className="architecture-stage"><span className="stage-number">02</span><h3>Event preprocessing &amp; profiling</h3><p>Missing/infinite value cleaning → fitted EventEncoder → stored TF-IDF vectorizer → cosine similarity with stored basepoint → scaler and clipping</p><span className="stage-output">Output: model-compatible event-profile feature vector</span></article><div className="architecture-arrow">↓</div>
                <article className="architecture-stage architecture-stage--models"><span className="stage-number">03</span><h3>AI learning / inference engine</h3><div className="architecture-models">{['FCNN', '1D-CNN', 'LSTM', 'Random Forest', 'Decision Tree', 'SVM', 'KNN', 'Naive Bayes'].map((model) => <span key={model}>{model}</span>)}</div><span className="stage-output">Output: class prediction + model score</span></article><div className="architecture-arrow">↓</div>
                <article className="architecture-stage"><span className="stage-number">04</span><h3>Detection &amp; evaluation</h3><p>Normal/Attack result · severity band · confusion matrix · Accuracy · Precision · Recall/TPR · FPR · Specificity · F1 · MCC · ROC-AUC / PR-AUC (when valid)</p><span className="stage-output">Output: detection result and measurable evaluation</span></article><div className="architecture-arrow">↓</div>
                <article className="architecture-stage architecture-stage--enhanced"><span className="stage-number">05</span><h3>Enhanced SIEM operations</h3><p>Multi-model consensus · disagreement review · source/destination alert correlation · batch drift screening · persistent SQLite alert queue · status updates · scan history · complete CSV export</p><span className="stage-output">Output: analyst-ready threat monitoring</span></article>
              </div>
              <div className="architecture-section"><h3 className="card-title">Mapping to the base research paper</h3><div className="table-wrap"><table className="data-table"><thead><tr><th>Research paper phase</th><th>Project module</th><th>Implementation detail</th></tr></thead><tbody><tr><td>Collected security events</td><td>CSV ingestion</td><td>Dataset selection, upload, inspection and schema validation</td></tr><tr><td>Data parsing / preprocessing</td><td>EventEncoder + cleaning</td><td>Fitted numerical bins, categorical tokens and missing-value handling</td></tr><tr><td>TF-IDF normalization</td><td>Stored vectorizer</td><td>Transforms event-token documents using the fitted vectorizer</td></tr><tr><td>Event profile / basepoints</td><td>Cosine similarity + scaler</td><td>Compares each vector to stored reference basepoints and prepares model features</td></tr><tr><td>ANN learning engine</td><td>FCNN / CNN / LSTM</td><td>Loads saved neural-network models for inference</td></tr><tr><td>Conventional ML evaluation</td><td>RF / DT / SVM / KNN / NB</td><td>Runs stored classifiers on the same prepared feature matrix</td></tr><tr><td>Threat detection / dashboard</td><td>CSV scan + React SIEM</td><td>Batch-based inference, alerts, analytics and investigation</td></tr></tbody></table></div><div className="architecture-caveat"><strong>Research fidelity note:</strong> The supplied artifacts use a fitted row-wise event encoder, TF-IDF vectorizer, basepoint similarity and scaler. Sliding-window grouping should only be added with corresponding retraining; changing inference features without retraining can make the input distribution incompatible with the saved models.</div></div>
              <div className="architecture-section"><h3 className="card-title">Project contributions / system improvements</h3><p className="note">The base paper already proposes ANN models and conventional classifier comparisons. These contributions describe the additional system capabilities implemented in this dashboard.</p><div className="contribution-grid"><article className="contribution-card"><span>CONTRIBUTION 01</span><h4>Consensus &amp; disagreement analysis</h4><p>Combines available model predictions, reports majority decisions and identifies records that need analyst review.</p></article><article className="contribution-card"><span>CONTRIBUTION 02</span><h4>False-alarm-aware evaluation</h4><p>Extends evaluation with FPR, TPR, specificity, balanced accuracy, MCC, ROC-AUC and PR-AUC when valid labels and scores exist.</p></article><article className="contribution-card"><span>CONTRIBUTION 03</span><h4>Persistent alert investigation</h4><p>Stores scan summaries and threat alerts in SQLite and supports New, Reviewed and Resolved workflows.</p></article><article className="contribution-card"><span>CONTRIBUTION 04</span><h4>Dataset transparency &amp; export</h4><p>Profiles incoming CSV files, previews records and exports the full input with row predictions and scores.</p></article><article className="contribution-card"><span>CONTRIBUTION 05</span><h4>Cross-record alert correlation</h4><p>Enriches suspicious rows with counts of other alerts sharing source or destination addresses when those columns exist.</p></article><article className="contribution-card"><span>CONTRIBUTION 06</span><h4>Batch feature-drift screening</h4><p>Compares numeric feature means with the last successful scan for the same dataset and flags potential shifts.</p></article><article className="contribution-card"><span>CONTRIBUTION 07 · NEW</span><h4>Universal CSV feature intelligence</h4><p>Profiles unfamiliar company CSVs, checks exact and normalized feature names, suggests aliases for analyst review and identifies unmatched columns without using paid LLM APIs.</p></article></div></div>
            </div>}

            {tab === 'alerts' && <div role="tabpanel" id="panel-alerts" aria-labelledby="tab-alerts"><div className="toolbar alert-toolbar"><div><h3 className="card-title">Persistent alert queue</h3><p className="note note--flush">Alerts are stored in the backend database and remain after a browser refresh.</p></div><div className="toolbar-actions"><select className="field-input select-sm" value={alertStatusFilter} onChange={(event) => setAlertStatusFilter(event.target.value)} aria-label="Filter alert status"><option value="all">All statuses</option><option value="new">New</option><option value="reviewed">Reviewed</option><option value="resolved">Resolved</option></select><button type="button" className="btn-ghost" onClick={refreshAlerts} disabled={alertsLoading}>{alertsLoading ? 'Refreshing…' : 'Refresh alerts'}</button></div></div><AlertsTable alerts={alerts.filter((alert) => alertStatusFilter === 'all' || alert.status === alertStatusFilter)} onStatusChange={handleAlertStatus} statusBusyId={statusBusyId} onInspect={inspectAlert} /></div>}

            {tab === 'history' && <div role="tabpanel" id="panel-history" aria-labelledby="tab-history">{history.length === 0 ? <div className="empty"><strong>No scans yet</strong><span>Completed scans are stored in the backend database and remain available after refresh.</span></div> : <><div className="toolbar"><p className="note note--flush">Persistent scan summaries. Detailed CSV records remain on your device unless exported.</p><button type="button" className="btn-ghost" onClick={handleClearHistory}>Clear history &amp; alerts</button></div><HistoryTable history={history} /></>}</div>}
          </section>
        </div>
      </main>

      {selectedThreat && <div className="modal-backdrop" onClick={() => setSelectedThreat(null)}><div className="modal" role="dialog" aria-modal="true" aria-labelledby="inspector-title" onClick={(event) => event.stopPropagation()}>
        <div className="modal-head"><h3 className="panel-title" id="inspector-title">Network flow inspector</h3><button type="button" className="modal-close" aria-label="Close inspector" onClick={() => setSelectedThreat(null)}>&times;</button></div>
        <div className="modal-body">
          {selectedThreat.meta && <><div className="inspect-summary"><SeverityBadge severity={selectedThreat.meta.severity} /><span>Model score <strong>{Number(selectedThreat.meta.score ?? 0).toFixed(3)}</strong></span>{(selectedThreat.meta.similarity_to_reference ?? selectedThreat.meta.similarity_to_normal) != null && <span>Reference similarity <strong>{Number(selectedThreat.meta.similarity_to_reference ?? selectedThreat.meta.similarity_to_normal).toFixed(3)}</strong></span>}<span>CSV row <strong>{num(selectedThreat.meta.row)}</strong></span>{selectedThreat.meta.alert_id && <span>Alert ID <strong>#{selectedThreat.meta.alert_id}</strong></span>}{selectedThreat.meta.status && <span>Status <strong>{selectedThreat.meta.status}</strong></span>}</div>
            {(selectedThreat.meta.source_ip || selectedThreat.meta.destination_ip) && <div className="inspect-correlation"><h4>Related traffic context</h4><p>Source: <strong>{selectedThreat.meta.source_ip || 'Not present'}</strong> · Destination: <strong>{selectedThreat.meta.destination_ip || 'Not present'}</strong></p><p>Related source alerts: <strong>{num(selectedThreat.meta.related_source_alerts || 0)}</strong> · related destination alerts: <strong>{num(selectedThreat.meta.related_destination_alerts || 0)}</strong></p><p className="note">Correlation is context for investigation, not proof that an IP is malicious.</p></div>}
            {selectedThreat.meta.unusual_events?.length > 0 && <div className="inspect-events"><h4>Unusual event features</h4><div className="chips">{selectedThreat.meta.unusual_events.map((event) => <span className="chip" key={event}>{event}</span>)}</div><p className="note">These features differ from the stored reference profile; they do not explain the model's internal reasoning.</p></div>}
          </>}
          {Object.entries(selectedThreat.data || {}).map(([key, value]) => <div key={key} className="kv-row"><span className="kv-key">{key}</span><span className="kv-val">{safeText(value)}</span></div>)}
        </div>
        <div className="modal-foot modal-foot--actions">{selectedThreat.meta?.alert_id && <><button type="button" className="btn-ghost" disabled={statusBusyId === selectedThreat.meta.alert_id} onClick={() => handleAlertStatus(selectedThreat.meta.alert_id, 'reviewed')}>Mark reviewed</button><button type="button" className="btn-ghost" disabled={statusBusyId === selectedThreat.meta.alert_id} onClick={() => handleAlertStatus(selectedThreat.meta.alert_id, 'resolved')}>Resolve alert</button></>}<button type="button" className="scan-btn" onClick={() => setSelectedThreat(null)}>Close inspector</button></div>
      </div></div>}
    </div>
  );
}
