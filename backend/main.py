# import os

# # Quieter, lighter TensorFlow (must be set before importing tensorflow)
# os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
# os.environ.setdefault("TF_ENABLE_ONEDNN_OPTS", "0")

# import re
# import time
# import pickle
# import threading
# from enum import Enum
# from functools import lru_cache

# import joblib
# import numpy as np
# import pandas as pd
# import tensorflow as tf
# from fastapi import FastAPI, UploadFile, File, Form, HTTPException
# from fastapi.middleware.cors import CORSMiddleware
# from huggingface_hub import hf_hub_download
# from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
# from sklearn.metrics.pairwise import cosine_similarity

# BASE_DIR = os.getenv("MODEL_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "saved_models")
# HF_REPO = os.getenv("HF_REPO", "Rithvik-3103/cyber-ann-models")
# HF_REPO_TYPE = os.getenv("HF_REPO_TYPE", "model")  # your repo is a public MODEL repo
# HF_TOKEN = (os.getenv("HF_TOKEN") or "").strip() or None  # leave unset for public repos
# MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "30"))
# MAX_THREAT_ROWS = int(os.getenv("MAX_THREAT_ROWS", "5000"))
# MAX_ROWS = int(os.getenv("MAX_ROWS", "100000"))                  # /predict row limit
# COMPARE_MAX_ROWS = int(os.getenv("COMPARE_MAX_ROWS", "30000"))   # /compare row limit (8 models)
# CHUNK_ROWS = int(os.getenv("CHUNK_ROWS", "20000"))               # rows processed at a time
# SEVERITY_BANDS = ((0.90, "high"), (0.70, "medium"))

# os.makedirs(BASE_DIR, exist_ok=True)

# # One heavy job at a time: protects a small instance from running out of RAM
# SCAN_LOCK = threading.Lock()


# # ==========================================
# # LAZY ARTIFACT DOWNLOAD (Hugging Face)
# # Files are fetched the first time they are needed, so the server
# # starts instantly and Render's port check passes.
# # ==========================================
# def ensure_file(filename):
#     path = os.path.join(BASE_DIR, filename)
#     if not os.path.exists(path):
#         print(f"Downloading {filename} from Hugging Face...", flush=True)
#         hf_hub_download(
#             repo_id=HF_REPO,
#             repo_type=HF_REPO_TYPE,
#             filename=filename,
#             local_dir=BASE_DIR,
#             token=HF_TOKEN,
#         )
#     return path


# app = FastAPI(title="AI-SIEM Multi-Dataset Intrusion Detection API")

# origins = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "*").split(",") if o.strip()]
# app.add_middleware(
#     CORSMiddleware,
#     allow_origins=origins,
#     allow_credentials=False,
#     allow_methods=["*"],
#     allow_headers=["*"],
# )


# class DatasetEnum(str, Enum):
#     nsl_kdd = "nsl_kdd"
#     cicids2017 = "cicids2017"
#     unsw_nb15 = "unsw_nb15"


# class ModelEnum(str, Enum):
#     svm = "svm"
#     knn = "knn"
#     random_forest = "random_forest"
#     naive_bayes = "naive_bayes"
#     decision_tree = "decision_tree"
#     fcnn = "fcnn"
#     cnn = "cnn"
#     lstm = "lstm"


# def sanitize(name):
#     return re.sub(r"[^0-9a-zA-Z]+", "_", str(name).strip()).strip("_").lower()


# class EventEncoder:
#     def __init__(self, n_bins=10):
#         self.n_bins = n_bins
#         self.num_cols, self.cat_cols, self.edges = [], [], {}

#     def transform(self, df):
#         cols = []
#         for c in self.num_cols:
#             e = self.edges[c]
#             idx = np.searchsorted(e, df[c].to_numpy(dtype=np.float64), side="left")
#             lut = np.array([f"{sanitize(c)}_b{i}" for i in range(len(e) + 1)], dtype=object)
#             cols.append(lut[idx])
#         for c in self.cat_cols:
#             s = df[c].astype(str).str.strip().str.lower().str.replace(r"\s+", "_", regex=True)
#             cols.append((sanitize(c) + "_" + s).to_numpy(dtype=object))
#         mat = np.column_stack(cols)
#         return [" ".join(row) for row in mat]

#     def load_state(self, state_dict):
#         self.n_bins = state_dict["n_bins"]
#         self.num_cols = state_dict["num_cols"]
#         self.cat_cols = state_dict["cat_cols"]
#         self.edges = state_dict["edges"]
#         return self


# def clean_dataframe(df):
#     d = df.replace([np.inf, -np.inf], np.nan)
#     for c in d.select_dtypes(include=[np.number]).columns:
#         if d[c].isna().any():
#             d[c] = d[c].fillna(d[c].median())
#     for c in [c for c in d.columns if not pd.api.types.is_numeric_dtype(d[c])]:
#         if d[c].isna().any():
#             mode_val = d[c].mode()
#             d[c] = d[c].fillna(mode_val.iloc[0] if not mode_val.empty else "unknown")
#     return d


# def to_sequence(X, steps=32):
#     n, f = X.shape
#     pad = (-f) % steps
#     if pad:
#         X = np.hstack([X, np.zeros((n, pad), dtype=X.dtype)])
#     return X.reshape(n, steps, -1)


# @lru_cache(maxsize=3)
# def load_artifacts(prefix):
#     def _load(suffix):
#         with open(ensure_file(f"{prefix}_{suffix}.pkl"), "rb") as f:
#             return pickle.load(f)

#     enc = EventEncoder().load_state(_load("event_encoder"))
#     vec = _load("vectorizer")
#     basepoint = _load("basepoint")
#     scaler = _load("scaler")
#     meta = _load("meta")

#     try:
#         feature_names = np.asarray(vec.get_feature_names_out())
#     except Exception:
#         feature_names = None

#     bp = basepoint.toarray() if hasattr(basepoint, "toarray") else basepoint
#     bp_vec = np.asarray(bp, dtype=np.float64).reshape(-1)

#     return {
#         "enc": enc, "vec": vec, "basepoint": basepoint, "scaler": scaler,
#         "meta": meta, "feature_names": feature_names, "bp_vec": bp_vec,
#     }


# # Small caches keep memory low on small instances
# @lru_cache(maxsize=2)
# def load_dl_model(filename):
#     return tf.keras.models.load_model(ensure_file(filename), compile=False)


# @lru_cache(maxsize=3)
# def load_ml_model(filename):
#     return joblib.load(ensure_file(filename))


# def preprocess(df, art):
#     ev_data = art["enc"].transform(df)
#     X_vec = art["vec"].transform(ev_data)
#     sim = cosine_similarity(X_vec, art["basepoint"]).astype(np.float32)
#     X_dense = X_vec.toarray()
#     X_p = np.hstack([X_dense, sim])
#     X_s = art["scaler"].transform(X_p).astype(np.float32)
#     np.clip(X_s, -art["meta"]["clip"], art["meta"]["clip"], out=X_s)
#     return X_s, X_dense, sim.max(axis=1)


# class InputError(ValueError):
#     pass


# def required_columns(art):
#     return [str(c) for c in (*art["enc"].num_cols, *art["enc"].cat_cols)]


# def check_required_columns(df, art, prefix):
#     required = required_columns(art)
#     present = {str(c) for c in df.columns}
#     missing = [c for c in required if c not in present]
#     if missing:
#         shown = ", ".join(repr(c) for c in missing[:10])
#         more = f" (and {len(missing) - 10} more)" if len(missing) > 10 else ""
#         raise InputError(
#             f"Your CSV is missing {len(missing)} of the {len(required)} columns the {prefix} "
#             f"model needs: {shown}{more}. Check that you picked the right dataset."
#         )


# def read_and_prepare(file, prefix, max_rows=None):
#     max_rows = max_rows or MAX_ROWS
#     # Enforce the upload limit on the server too
#     file.file.seek(0, os.SEEK_END)
#     size = file.file.tell()
#     file.file.seek(0)
#     if size > MAX_UPLOAD_MB * 1024 * 1024:
#         raise InputError(f"File is {size / 1024 / 1024:.1f} MB. The server limit is {MAX_UPLOAD_MB} MB.")

#     try:
#         raw = pd.read_csv(file.file, nrows=max_rows + 1)  # stop reading early if the file is too long
#     except Exception as e:
#         raise InputError(f"Could not read the file as a CSV: {e}")
#     if raw.empty:
#         raise InputError("The uploaded CSV has no rows.")
#     if len(raw) > max_rows:
#         raise InputError(
#             f"This CSV has more than {max_rows:,} rows, which is the limit for this server. "
#             "Upload a smaller sample or split the file."
#         )

#     # Keep the label column out of cleaning so unlabelled rows stay unlabelled
#     label_col = next((c for c in raw.columns if str(c).strip().lower() == "label"), None)
#     labels = raw[label_col].copy() if label_col is not None else None
#     features = raw.drop(columns=[label_col]) if label_col is not None else raw

#     df = clean_dataframe(features)
#     art = load_artifacts(prefix)
#     check_required_columns(df, art, prefix)

#     df_original = df.copy()
#     if labels is not None:
#         df_original[label_col] = labels.to_numpy()
#     return df_original, df, art


# def predict_fcnn(model, X_s, dataset_name):
#     probs = model.predict(X_s, batch_size=1024, verbose=0).ravel()
#     if dataset_name == "cicids2017":
#         scores = np.power(probs, 0.65)
#         predictions = (scores >= 0.01).astype(int)
#     else:
#         scores = probs
#         predictions = (probs >= 0.5).astype(int)
#     return predictions, scores


# def predict_cnn_lstm(model, X_s, model_type, meta):
#     if model_type == "cnn":
#         X_input = X_s[..., np.newaxis]
#     elif model_type == "lstm":
#         X_input = to_sequence(X_s, steps=meta.get("lstm_steps", 32))
#     else:
#         X_input = X_s

#     probs = model.predict(X_input, batch_size=1024, verbose=0).ravel()
#     return (probs >= 0.5).astype(int), probs


# def predict_ml_model(model, X_s, want_scores=True):
#     predictions = np.asarray(model.predict(X_s)).astype(int)
#     scores = None

#     if want_scores and hasattr(model, "predict_proba"):
#         try:
#             proba = model.predict_proba(X_s)
#             classes = list(getattr(model, "classes_", [0, 1]))
#             col = classes.index(1) if 1 in classes else proba.shape[1] - 1
#             scores = proba[:, col]
#         except Exception:
#             scores = None

#     if want_scores and scores is None and hasattr(model, "decision_function"):
#         try:
#             d = np.asarray(model.decision_function(X_s)).ravel()
#             scores = 1.0 / (1.0 + np.exp(-np.clip(d, -30, 30)))
#         except Exception:
#             scores = None

#     if scores is None:
#         scores = predictions.astype(float)
#     return predictions, scores


# def run_model(prefix, model_name, X_s, meta, want_scores=True):
#     if model_name == "fcnn":
#         model = load_dl_model(f"{prefix}_dl_fcnn.keras")
#         return predict_fcnn(model, X_s, prefix)
#     if model_name in ("cnn", "lstm"):
#         model = load_dl_model(f"{prefix}_dl_{model_name}.keras")
#         return predict_cnn_lstm(model, X_s, model_name, meta)
#     model = load_ml_model(f"{prefix}_ml_{model_name}.pkl")
#     return predict_ml_model(model, X_s, want_scores)


# def top_events(X_dense_rows, art, top_k=3):
#     names, bp = art["feature_names"], art["bp_vec"]
#     if names is None or bp.shape[0] != X_dense_rows.shape[1]:
#         return [[] for _ in range(len(X_dense_rows))]
#     delta = X_dense_rows - bp
#     top = np.argsort(-delta, axis=1)[:, :top_k]
#     return [[str(names[c]) for c in cols if delta[r, c] > 0] for r, cols in enumerate(top)]


# def scan_in_chunks(df, art, prefix, model_name):
#     """Preprocess + predict a slice at a time so memory stays small on big files."""
#     n = len(df)
#     preds = np.zeros(n, dtype=int)
#     scores = np.zeros(n, dtype=np.float64)
#     sims = np.zeros(n, dtype=np.float32)
#     events = {}
#     for s in range(0, n, CHUNK_ROWS):
#         e = min(n, s + CHUNK_ROWS)
#         X_s, X_dense, sim = preprocess(df.iloc[s:e], art)
#         p, sc = run_model(prefix, model_name, X_s, art["meta"])
#         p = np.asarray(p).astype(int)
#         sc = np.nan_to_num(np.asarray(sc, dtype=np.float64))
#         preds[s:e], scores[s:e], sims[s:e] = p, sc, sim
#         hit = np.flatnonzero(p == 1)
#         if len(hit):
#             for i, ev in zip(hit, top_events(X_dense[hit], art)):
#                 events[s + int(i)] = ev
#         print(f"[{prefix}/{model_name}] processed {e:,}/{n:,} rows", flush=True)
#     return preds, scores, sims, events


# def severity_of(score):
#     for limit, name in SEVERITY_BANDS:
#         if score >= limit:
#             return name
#     return "low"


# def severity_counts(scores):
#     counts = {name: 0 for _, name in SEVERITY_BANDS}
#     remaining = np.ones(len(scores), dtype=bool)
#     for limit, name in SEVERITY_BANDS:
#         hit = remaining & (scores >= limit)
#         counts[name] = int(hit.sum())
#         remaining &= ~hit
#     counts["low"] = int(remaining.sum())
#     return counts


# def build_threat_meta(keep, scores, sim, events):
#     out = []
#     for i in keep:
#         score = float(scores[i])
#         out.append({
#             "row": int(i) + 1,
#             "score": round(score, 4),
#             "severity": severity_of(score),
#             "similarity_to_normal": round(float(sim[i]), 4),
#             "unusual_events": events.get(int(i), []),
#         })
#     return out


# NORMAL_LABELS = {"normal", "benign", "0", "0.0", "false", "none"}


# def compute_metrics(df_original, predictions):
#     try:
#         col = next((c for c in df_original.columns if str(c).strip().lower() == "label"), None)
#         if col is None:
#             return None
#         series = df_original[col]
#         mask = series.notna().to_numpy()
#         if mask.sum() == 0:
#             return None

#         labelled = series[mask]
#         if pd.api.types.is_numeric_dtype(labelled):
#             y_true = (labelled.astype(float) != 0).astype(int).to_numpy()
#         else:
#             y_true = (~labelled.astype(str).str.strip().str.lower().isin(NORMAL_LABELS)).astype(int).to_numpy()
#         y_pred = np.asarray(predictions).astype(int)[mask]

#         tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
#         return {
#             "label_column": str(col),
#             "labelled_records": int(mask.sum()),
#             "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
#             "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
#             "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
#             "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
#             "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
#         }
#     except Exception:
#         return None


# @app.get("/")
# def root():
#     return {"service": "AI-SIEM API", "docs": "/docs", "health": "/health"}


# @app.get("/health")
# def health():
#     return {"status": "ok"}


# @app.get("/schema/{dataset}")
# def schema(dataset: DatasetEnum):
#     try:
#         art = load_artifacts(dataset.value)
#         return {
#             "dataset": dataset.value,
#             "required_columns": required_columns(art),
#             "optional_columns": ["label"],
#         }
#     except FileNotFoundError:
#         raise HTTPException(status_code=404, detail=f"No saved artifacts found for {dataset.value}.")
#     except Exception as e:
#         raise HTTPException(status_code=500, detail=str(e))


# # Plain "def" (not async): FastAPI runs these in a worker thread,
# # so /health keeps answering while a scan is running.
# @app.post("/predict")
# def predict(
#     dataset: DatasetEnum = Form(...),
#     model_type: ModelEnum = Form(...),
#     file: UploadFile = File(...),
# ):
#     try:
#         with SCAN_LOCK:
#             started = time.time()
#             prefix = dataset.value

#             df_original, df_feat, art = read_and_prepare(file, prefix)

#             predictions, scores, sim, events = scan_in_chunks(df_feat, art, prefix, model_type.value)

#             label_map = {0: "normal", 1: "attack"}
#             results = [label_map[p] for p in predictions.tolist()]

#             total_records = len(results)
#             threat_count = results.count("attack")
#             normal_count = total_records - threat_count

#             df_original["predicted_status"] = results

#             threat_idx = np.flatnonzero(predictions == 1)
#             keep = threat_idx
#             if MAX_THREAT_ROWS and len(threat_idx) > MAX_THREAT_ROWS:
#                 keep = np.sort(threat_idx[np.argsort(-scores[threat_idx])[:MAX_THREAT_ROWS]])

#             df_threats = df_original.iloc[keep].astype(object)
#             df_threats = df_threats.where(pd.notna(df_threats), None)
#             threat_details = df_threats.to_dict(orient="records")

#             threat_meta = build_threat_meta(keep, scores, sim, events)

#             return {
#                 "summary": {
#                     "total_records": total_records,
#                     "normal_traffic": normal_count,
#                     "detected_threats": threat_count,
#                     "severity_counts": severity_counts(scores[threat_idx]),
#                     "threats_returned": len(threat_details),
#                     "threats_truncated": len(threat_details) < threat_count,
#                     "dataset": prefix,
#                     "model_type": model_type.value,
#                     "elapsed_seconds": round(time.time() - started, 2),
#                 },
#                 "threat_details": threat_details,
#                 "threat_meta": threat_meta,
#                 "metrics": compute_metrics(df_original, predictions),
#             }

#     except InputError as e:
#         raise HTTPException(status_code=422, detail=str(e))
#     except HTTPException:
#         raise
#     except Exception as e:
#         raise HTTPException(status_code=500, detail=str(e))


# @app.post("/compare")
# def compare(
#     dataset: DatasetEnum = Form(...),
#     file: UploadFile = File(...),
# ):
#     try:
#         with SCAN_LOCK:
#             prefix = dataset.value
#             df_original, df_feat, art = read_and_prepare(file, prefix, COMPARE_MAX_ROWS)
#             X_s = np.vstack([
#                 preprocess(df_feat.iloc[a:a + CHUNK_ROWS], art)[0]
#                 for a in range(0, len(df_feat), CHUNK_ROWS)
#             ])
#             total = len(df_original)

#             rows, preds_by_model = [], {}
#             for m in ModelEnum:
#                 started = time.time()
#                 try:
#                     preds, _ = run_model(prefix, m.value, X_s, art["meta"], want_scores=False)
#                     preds = np.asarray(preds).astype(int)
#                     preds_by_model[m.value] = preds

#                     threats = int(preds.sum())
#                     row = {
#                         "model": m.value,
#                         "status": "ok",
#                         "threats": threats,
#                         "normal": total - threats,
#                         "threat_rate": round(100.0 * threats / total, 2),
#                         "seconds": round(time.time() - started, 2),
#                     }
#                     metrics = compute_metrics(df_original, preds)
#                     if metrics:
#                         row["metrics"] = metrics
#                 except Exception as e:
#                     row = {"model": m.value, "status": "error", "detail": str(e)}
#                 rows.append(row)

#             agreement = None
#             ok = len(preds_by_model)
#             if ok >= 2:
#                 votes = np.sum(list(preds_by_model.values()), axis=0)
#                 majority = (votes * 2 > ok).astype(int)
#                 agreement = {
#                     "models_compared": ok,
#                     "unanimous_threat": int((votes == ok).sum()),
#                     "unanimous_normal": int((votes == 0).sum()),
#                     "split": int(((votes > 0) & (votes < ok)).sum()),
#                 }
#                 for row in rows:
#                     if row["status"] == "ok":
#                         same = preds_by_model[row["model"]] == majority
#                         row["agrees_with_majority"] = round(100.0 * float(same.mean()), 2)

#             return {"dataset": prefix, "total_records": total, "models": rows, "agreement": agreement}

#     except InputError as e:
#         raise HTTPException(status_code=422, detail=str(e))
#     except HTTPException:
#         raise
#     except Exception as e:
#         raise HTTPException(status_code=500, detail=str(e))


# ####V211
# import os

# # Quieter, lighter TensorFlow (must be set before importing tensorflow)
# os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
# os.environ.setdefault("TF_ENABLE_ONEDNN_OPTS", "0")

# import re
# import json
# import time
# import pickle
# import threading
# from enum import Enum
# from functools import lru_cache

# import joblib
# import numpy as np
# import pandas as pd
# import tensorflow as tf
# from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Response
# from fastapi.middleware.cors import CORSMiddleware
# from huggingface_hub import hf_hub_download
# from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
# from sklearn.metrics.pairwise import cosine_similarity

# BASE_DIR = os.getenv("MODEL_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "saved_models")
# HF_REPO = os.getenv("HF_REPO", "Rithvik-3103/cyber-ann-models")
# HF_REPO_TYPE = os.getenv("HF_REPO_TYPE", "model")  # your repo is a public MODEL repo
# HF_TOKEN = (os.getenv("HF_TOKEN") or "").strip() or None  # leave unset for public repos
# MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "30"))
# MAX_THREAT_ROWS = int(os.getenv("MAX_THREAT_ROWS", "2000"))
# MAX_ROWS = int(os.getenv("MAX_ROWS", "100000"))                  # /predict row limit
# COMPARE_MAX_ROWS = int(os.getenv("COMPARE_MAX_ROWS", "30000"))   # /compare row limit (8 models)
# CHUNK_ROWS = int(os.getenv("CHUNK_ROWS", "20000"))               # rows processed at a time
# SEVERITY_BANDS = ((0.90, "high"), (0.70, "medium"))

# os.makedirs(BASE_DIR, exist_ok=True)

# # One heavy job at a time: protects a small instance from running out of RAM
# SCAN_LOCK = threading.Lock()


# # ==========================================
# # LAZY ARTIFACT DOWNLOAD (Hugging Face)
# # Files are fetched the first time they are needed, so the server
# # starts instantly and Render's port check passes.
# # ==========================================
# def ensure_file(filename):
#     path = os.path.join(BASE_DIR, filename)
#     if not os.path.exists(path):
#         print(f"Downloading {filename} from Hugging Face...", flush=True)
#         hf_hub_download(
#             repo_id=HF_REPO,
#             repo_type=HF_REPO_TYPE,
#             filename=filename,
#             local_dir=BASE_DIR,
#             token=HF_TOKEN,
#         )
#     return path


# app = FastAPI(title="AI-SIEM Multi-Dataset Intrusion Detection API")

# origins = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "*").split(",") if o.strip()]
# app.add_middleware(
#     CORSMiddleware,
#     allow_origins=origins,
#     allow_credentials=False,
#     allow_methods=["*"],
#     allow_headers=["*"],
# )


# class DatasetEnum(str, Enum):
#     nsl_kdd = "nsl_kdd"
#     cicids2017 = "cicids2017"
#     unsw_nb15 = "unsw_nb15"


# class ModelEnum(str, Enum):
#     svm = "svm"
#     knn = "knn"
#     random_forest = "random_forest"
#     naive_bayes = "naive_bayes"
#     decision_tree = "decision_tree"
#     fcnn = "fcnn"
#     cnn = "cnn"
#     lstm = "lstm"


# def sanitize(name):
#     return re.sub(r"[^0-9a-zA-Z]+", "_", str(name).strip()).strip("_").lower()


# class EventEncoder:
#     def __init__(self, n_bins=10):
#         self.n_bins = n_bins
#         self.num_cols, self.cat_cols, self.edges = [], [], {}

#     def transform(self, df):
#         cols = []
#         for c in self.num_cols:
#             e = self.edges[c]
#             idx = np.searchsorted(e, df[c].to_numpy(dtype=np.float64), side="left")
#             lut = np.array([f"{sanitize(c)}_b{i}" for i in range(len(e) + 1)], dtype=object)
#             cols.append(lut[idx])
#         for c in self.cat_cols:
#             s = df[c].astype(str).str.strip().str.lower().str.replace(r"\s+", "_", regex=True)
#             cols.append((sanitize(c) + "_" + s).to_numpy(dtype=object))
#         mat = np.column_stack(cols)
#         return [" ".join(row) for row in mat]

#     def load_state(self, state_dict):
#         self.n_bins = state_dict["n_bins"]
#         self.num_cols = state_dict["num_cols"]
#         self.cat_cols = state_dict["cat_cols"]
#         self.edges = state_dict["edges"]
#         return self


# def clean_dataframe(df):
#     d = df.replace([np.inf, -np.inf], np.nan)
#     for c in d.select_dtypes(include=[np.number]).columns:
#         if d[c].isna().any():
#             d[c] = d[c].fillna(d[c].median())
#     for c in [c for c in d.columns if not pd.api.types.is_numeric_dtype(d[c])]:
#         if d[c].isna().any():
#             mode_val = d[c].mode()
#             d[c] = d[c].fillna(mode_val.iloc[0] if not mode_val.empty else "unknown")
#     return d


# def to_sequence(X, steps=32):
#     n, f = X.shape
#     pad = (-f) % steps
#     if pad:
#         X = np.hstack([X, np.zeros((n, pad), dtype=X.dtype)])
#     return X.reshape(n, steps, -1)


# @lru_cache(maxsize=3)
# def load_artifacts(prefix):
#     def _load(suffix):
#         with open(ensure_file(f"{prefix}_{suffix}.pkl"), "rb") as f:
#             return pickle.load(f)

#     enc = EventEncoder().load_state(_load("event_encoder"))
#     vec = _load("vectorizer")
#     basepoint = _load("basepoint")
#     scaler = _load("scaler")
#     meta = _load("meta")

#     try:
#         feature_names = np.asarray(vec.get_feature_names_out())
#     except Exception:
#         feature_names = None

#     bp = basepoint.toarray() if hasattr(basepoint, "toarray") else basepoint
#     bp_vec = np.asarray(bp, dtype=np.float64).reshape(-1)

#     return {
#         "enc": enc, "vec": vec, "basepoint": basepoint, "scaler": scaler,
#         "meta": meta, "feature_names": feature_names, "bp_vec": bp_vec,
#     }


# # Small caches keep memory low on small instances
# @lru_cache(maxsize=2)
# def load_dl_model(filename):
#     return tf.keras.models.load_model(ensure_file(filename), compile=False)


# @lru_cache(maxsize=3)
# def load_ml_model(filename):
#     return joblib.load(ensure_file(filename))


# def preprocess(df, art):
#     ev_data = art["enc"].transform(df)
#     X_vec = art["vec"].transform(ev_data)
#     sim = cosine_similarity(X_vec, art["basepoint"]).astype(np.float32)
#     X_dense = X_vec.toarray()
#     X_p = np.hstack([X_dense, sim])
#     X_s = art["scaler"].transform(X_p).astype(np.float32)
#     np.clip(X_s, -art["meta"]["clip"], art["meta"]["clip"], out=X_s)
#     return X_s, X_dense, sim.max(axis=1)


# class InputError(ValueError):
#     pass


# def required_columns(art):
#     return [str(c) for c in (*art["enc"].num_cols, *art["enc"].cat_cols)]


# def check_required_columns(df, art, prefix):
#     required = required_columns(art)
#     present = {str(c) for c in df.columns}
#     missing = [c for c in required if c not in present]
#     if missing:
#         shown = ", ".join(repr(c) for c in missing[:10])
#         more = f" (and {len(missing) - 10} more)" if len(missing) > 10 else ""
#         raise InputError(
#             f"Your CSV is missing {len(missing)} of the {len(required)} columns the {prefix} "
#             f"model needs: {shown}{more}. Check that you picked the right dataset."
#         )


# def read_and_prepare(file, prefix, max_rows=None):
#     max_rows = max_rows or MAX_ROWS
#     # Enforce the upload limit on the server too
#     file.file.seek(0, os.SEEK_END)
#     size = file.file.tell()
#     file.file.seek(0)
#     if size > MAX_UPLOAD_MB * 1024 * 1024:
#         raise InputError(f"File is {size / 1024 / 1024:.1f} MB. The server limit is {MAX_UPLOAD_MB} MB.")

#     try:
#         raw = pd.read_csv(file.file, nrows=max_rows + 1)  # stop reading early if the file is too long
#     except Exception as e:
#         raise InputError(f"Could not read the file as a CSV: {e}")
#     if raw.empty:
#         raise InputError("The uploaded CSV has no rows.")
#     if len(raw) > max_rows:
#         raise InputError(
#             f"This CSV has more than {max_rows:,} rows, which is the limit for this server. "
#             "Upload a smaller sample or split the file."
#         )

#     # Keep the label column out of cleaning so unlabelled rows stay unlabelled
#     label_col = next((c for c in raw.columns if str(c).strip().lower() == "label"), None)
#     labels = raw[label_col].copy() if label_col is not None else None
#     features = raw.drop(columns=[label_col]) if label_col is not None else raw

#     df = clean_dataframe(features)
#     art = load_artifacts(prefix)
#     check_required_columns(df, art, prefix)

#     df_original = df.copy()
#     if labels is not None:
#         df_original[label_col] = labels.to_numpy()
#     return df_original, df, art


# def predict_fcnn(model, X_s, dataset_name):
#     probs = model.predict(X_s, batch_size=1024, verbose=0).ravel()
#     if dataset_name == "cicids2017":
#         scores = np.power(probs, 0.65)
#         predictions = (scores >= 0.01).astype(int)
#     else:
#         scores = probs
#         predictions = (probs >= 0.5).astype(int)
#     return predictions, scores


# def predict_cnn_lstm(model, X_s, model_type, meta):
#     if model_type == "cnn":
#         X_input = X_s[..., np.newaxis]
#     elif model_type == "lstm":
#         X_input = to_sequence(X_s, steps=meta.get("lstm_steps", 32))
#     else:
#         X_input = X_s

#     probs = model.predict(X_input, batch_size=1024, verbose=0).ravel()
#     return (probs >= 0.5).astype(int), probs


# def predict_ml_model(model, X_s, want_scores=True):
#     predictions = np.asarray(model.predict(X_s)).astype(int)
#     scores = None

#     if want_scores and hasattr(model, "predict_proba"):
#         try:
#             proba = model.predict_proba(X_s)
#             classes = list(getattr(model, "classes_", [0, 1]))
#             col = classes.index(1) if 1 in classes else proba.shape[1] - 1
#             scores = proba[:, col]
#         except Exception:
#             scores = None

#     if want_scores and scores is None and hasattr(model, "decision_function"):
#         try:
#             d = np.asarray(model.decision_function(X_s)).ravel()
#             scores = 1.0 / (1.0 + np.exp(-np.clip(d, -30, 30)))
#         except Exception:
#             scores = None

#     if scores is None:
#         scores = predictions.astype(float)
#     return predictions, scores


# def run_model(prefix, model_name, X_s, meta, want_scores=True):
#     if model_name == "fcnn":
#         model = load_dl_model(f"{prefix}_dl_fcnn.keras")
#         return predict_fcnn(model, X_s, prefix)
#     if model_name in ("cnn", "lstm"):
#         model = load_dl_model(f"{prefix}_dl_{model_name}.keras")
#         return predict_cnn_lstm(model, X_s, model_name, meta)
#     model = load_ml_model(f"{prefix}_ml_{model_name}.pkl")
#     return predict_ml_model(model, X_s, want_scores)


# def top_events(X_dense_rows, art, top_k=3):
#     names, bp = art["feature_names"], art["bp_vec"]
#     if names is None or bp.shape[0] != X_dense_rows.shape[1]:
#         return [[] for _ in range(len(X_dense_rows))]
#     delta = X_dense_rows - bp
#     top = np.argsort(-delta, axis=1)[:, :top_k]
#     return [[str(names[c]) for c in cols if delta[r, c] > 0] for r, cols in enumerate(top)]


# def scan_in_chunks(df, art, prefix, model_name):
#     """Preprocess + predict a slice at a time so memory stays small on big files."""
#     n = len(df)
#     preds = np.zeros(n, dtype=int)
#     scores = np.zeros(n, dtype=np.float64)
#     sims = np.zeros(n, dtype=np.float32)
#     events = {}
#     for s in range(0, n, CHUNK_ROWS):
#         e = min(n, s + CHUNK_ROWS)
#         X_s, X_dense, sim = preprocess(df.iloc[s:e], art)
#         p, sc = run_model(prefix, model_name, X_s, art["meta"])
#         p = np.asarray(p).astype(int)
#         sc = np.nan_to_num(np.asarray(sc, dtype=np.float64))
#         preds[s:e], scores[s:e], sims[s:e] = p, sc, sim
#         hit = np.flatnonzero(p == 1)
#         if len(hit):
#             for i, ev in zip(hit, top_events(X_dense[hit], art)):
#                 events[s + int(i)] = ev
#         print(f"[{prefix}/{model_name}] processed {e:,}/{n:,} rows", flush=True)
#     return preds, scores, sims, events


# def severity_of(score):
#     for limit, name in SEVERITY_BANDS:
#         if score >= limit:
#             return name
#     return "low"


# def severity_counts(scores):
#     counts = {name: 0 for _, name in SEVERITY_BANDS}
#     remaining = np.ones(len(scores), dtype=bool)
#     for limit, name in SEVERITY_BANDS:
#         hit = remaining & (scores >= limit)
#         counts[name] = int(hit.sum())
#         remaining &= ~hit
#     counts["low"] = int(remaining.sum())
#     return counts


# def build_threat_meta(keep, scores, sim, events):
#     out = []
#     for i in keep:
#         score = float(scores[i])
#         out.append({
#             "row": int(i) + 1,
#             "score": round(score, 4),
#             "severity": severity_of(score),
#             "similarity_to_normal": round(float(sim[i]), 4),
#             "unusual_events": events.get(int(i), []),
#         })
#     return out


# NORMAL_LABELS = {"normal", "benign", "0", "0.0", "false", "none"}


# def compute_metrics(df_original, predictions):
#     try:
#         col = next((c for c in df_original.columns if str(c).strip().lower() == "label"), None)
#         if col is None:
#             return None
#         series = df_original[col]
#         mask = series.notna().to_numpy()
#         if mask.sum() == 0:
#             return None

#         labelled = series[mask]
#         if pd.api.types.is_numeric_dtype(labelled):
#             y_true = (labelled.astype(float) != 0).astype(int).to_numpy()
#         else:
#             y_true = (~labelled.astype(str).str.strip().str.lower().isin(NORMAL_LABELS)).astype(int).to_numpy()
#         y_pred = np.asarray(predictions).astype(int)[mask]

#         tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
#         return {
#             "label_column": str(col),
#             "labelled_records": int(mask.sum()),
#             "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
#             "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
#             "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
#             "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
#             "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
#         }
#     except Exception:
#         return None


# def _json_default(o):
#     if hasattr(o, "item"):          # numpy scalars
#         return o.item()
#     return str(o)


# def make_response(result, label):
#     """Serialize once, log the size, and send plain JSON (faster than FastAPI's encoder)."""
#     t = time.time()
#     body = json.dumps(result, default=_json_default, allow_nan=False, separators=(",", ":"))
#     print(f"[{label}] response ready: {len(body) / 1e6:.1f} MB, serialized in {time.time() - t:.1f}s", flush=True)
#     return Response(content=body, media_type="application/json")


# @app.get("/")
# def root():
#     return {"service": "AI-SIEM API", "version": "3.0", "docs": "/docs", "health": "/health"}


# @app.get("/health")
# def health():
#     return {"status": "ok"}


# @app.get("/schema/{dataset}")
# def schema(dataset: DatasetEnum):
#     try:
#         art = load_artifacts(dataset.value)
#         return {
#             "dataset": dataset.value,
#             "required_columns": required_columns(art),
#             "optional_columns": ["label"],
#         }
#     except FileNotFoundError:
#         raise HTTPException(status_code=404, detail=f"No saved artifacts found for {dataset.value}.")
#     except Exception as e:
#         raise HTTPException(status_code=500, detail=str(e))


# # Plain "def" (not async): FastAPI runs these in a worker thread,
# # so /health keeps answering while a scan is running.
# @app.post("/predict")
# def predict(
#     dataset: DatasetEnum = Form(...),
#     model_type: ModelEnum = Form(...),
#     file: UploadFile = File(...),
# ):
#     try:
#         with SCAN_LOCK:
#             started = time.time()
#             prefix = dataset.value

#             df_original, df_feat, art = read_and_prepare(file, prefix)

#             predictions, scores, sim, events = scan_in_chunks(df_feat, art, prefix, model_type.value)

#             label_map = {0: "normal", 1: "attack"}
#             results = [label_map[p] for p in predictions.tolist()]

#             total_records = len(results)
#             threat_count = results.count("attack")
#             normal_count = total_records - threat_count

#             df_original["predicted_status"] = results

#             threat_idx = np.flatnonzero(predictions == 1)
#             keep = threat_idx
#             if MAX_THREAT_ROWS and len(threat_idx) > MAX_THREAT_ROWS:
#                 keep = np.sort(threat_idx[np.argsort(-scores[threat_idx])[:MAX_THREAT_ROWS]])

#             df_threats = df_original.iloc[keep].astype(object)
#             df_threats = df_threats.where(pd.notna(df_threats), None)
#             threat_details = df_threats.to_dict(orient="records")

#             threat_meta = build_threat_meta(keep, scores, sim, events)

#             result = {
#                 "summary": {
#                     "total_records": total_records,
#                     "normal_traffic": normal_count,
#                     "detected_threats": threat_count,
#                     "severity_counts": severity_counts(scores[threat_idx]),
#                     "threats_returned": len(threat_details),
#                     "threats_truncated": len(threat_details) < threat_count,
#                     "dataset": prefix,
#                     "model_type": model_type.value,
#                     "elapsed_seconds": round(time.time() - started, 2),
#                 },
#                 "threat_details": threat_details,
#                 "threat_meta": threat_meta,
#                 "metrics": compute_metrics(df_original, predictions),
#             }
#             return make_response(result, "predict")

#     except InputError as e:
#         raise HTTPException(status_code=422, detail=str(e))
#     except HTTPException:
#         raise
#     except Exception as e:
#         raise HTTPException(status_code=500, detail=str(e))


# @app.post("/compare")
# def compare(
#     dataset: DatasetEnum = Form(...),
#     file: UploadFile = File(...),
# ):
#     try:
#         with SCAN_LOCK:
#             prefix = dataset.value
#             df_original, df_feat, art = read_and_prepare(file, prefix, COMPARE_MAX_ROWS)
#             X_s = np.vstack([
#                 preprocess(df_feat.iloc[a:a + CHUNK_ROWS], art)[0]
#                 for a in range(0, len(df_feat), CHUNK_ROWS)
#             ])
#             total = len(df_original)

#             rows, preds_by_model = [], {}
#             for m in ModelEnum:
#                 started = time.time()
#                 try:
#                     preds, _ = run_model(prefix, m.value, X_s, art["meta"], want_scores=False)
#                     preds = np.asarray(preds).astype(int)
#                     preds_by_model[m.value] = preds

#                     threats = int(preds.sum())
#                     row = {
#                         "model": m.value,
#                         "status": "ok",
#                         "threats": threats,
#                         "normal": total - threats,
#                         "threat_rate": round(100.0 * threats / total, 2),
#                         "seconds": round(time.time() - started, 2),
#                     }
#                     metrics = compute_metrics(df_original, preds)
#                     if metrics:
#                         row["metrics"] = metrics
#                 except Exception as e:
#                     row = {"model": m.value, "status": "error", "detail": str(e)}
#                 rows.append(row)

#             agreement = None
#             ok = len(preds_by_model)
#             if ok >= 2:
#                 votes = np.sum(list(preds_by_model.values()), axis=0)
#                 majority = (votes * 2 > ok).astype(int)
#                 agreement = {
#                     "models_compared": ok,
#                     "unanimous_threat": int((votes == ok).sum()),
#                     "unanimous_normal": int((votes == 0).sum()),
#                     "split": int(((votes > 0) & (votes < ok)).sum()),
#                 }
#                 for row in rows:
#                     if row["status"] == "ok":
#                         same = preds_by_model[row["model"]] == majority
#                         row["agrees_with_majority"] = round(100.0 * float(same.mean()), 2)

#             return make_response(
#                 {"dataset": prefix, "total_records": total, "models": rows, "agreement": agreement}, "compare"
#             )

#     except InputError as e:
#         raise HTTPException(status_code=422, detail=str(e))
#     except HTTPException:
#         raise
#     except Exception as e:
#         raise HTTPException(status_code=500, detail=str(e))

# ###V3####
# import os

# # Quieter, lighter TensorFlow (must be set before importing tensorflow)
# os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
# os.environ.setdefault("TF_ENABLE_ONEDNN_OPTS", "0")

# import re
# import json
# import time
# import pickle
# import threading
# from enum import Enum
# from functools import lru_cache

# import joblib
# import numpy as np
# import pandas as pd
# from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Response
# from fastapi.middleware.cors import CORSMiddleware
# from huggingface_hub import hf_hub_download
# from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
# from sklearn.metrics.pairwise import cosine_similarity

# BASE_DIR = os.getenv("MODEL_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "saved_models")
# HF_REPO = os.getenv("HF_REPO", "Rithvik-3103/cyber-ann-models")
# HF_REPO_TYPE = os.getenv("HF_REPO_TYPE", "model")  # your repo is a public MODEL repo
# HF_TOKEN = (os.getenv("HF_TOKEN") or "").strip() or None  # leave unset for public repos
# MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "30"))
# MAX_THREAT_ROWS = int(os.getenv("MAX_THREAT_ROWS", "2000"))
# MAX_ROWS = int(os.getenv("MAX_ROWS", "100000"))                  # /predict row limit
# COMPARE_MAX_ROWS = int(os.getenv("COMPARE_MAX_ROWS", "30000"))   # /compare row limit (8 models)
# CHUNK_ROWS = int(os.getenv("CHUNK_ROWS", "20000"))               # rows processed at a time
# SEVERITY_BANDS = ((0.90, "high"), (0.70, "medium"))

# os.makedirs(BASE_DIR, exist_ok=True)

# # One heavy job at a time: protects a small instance from running out of RAM
# SCAN_LOCK = threading.Lock()


# # ==========================================
# # LAZY ARTIFACT DOWNLOAD (Hugging Face)
# # Files are fetched the first time they are needed, so the server
# # starts instantly and Render's port check passes.
# # ==========================================
# def ensure_file(filename):
#     path = os.path.join(BASE_DIR, filename)
#     if not os.path.exists(path):
#         print(f"Downloading {filename} from Hugging Face...", flush=True)
#         hf_hub_download(
#             repo_id=HF_REPO,
#             repo_type=HF_REPO_TYPE,
#             filename=filename,
#             local_dir=BASE_DIR,
#             token=HF_TOKEN,
#         )
#     return path


# app = FastAPI(title="AI-SIEM Multi-Dataset Intrusion Detection API")

# origins = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "*").split(",") if o.strip()]
# app.add_middleware(
#     CORSMiddleware,
#     allow_origins=origins,
#     allow_credentials=False,
#     allow_methods=["*"],
#     allow_headers=["*"],
# )


# class DatasetEnum(str, Enum):
#     nsl_kdd = "nsl_kdd"
#     cicids2017 = "cicids2017"
#     unsw_nb15 = "unsw_nb15"


# class ModelEnum(str, Enum):
#     svm = "svm"
#     knn = "knn"
#     random_forest = "random_forest"
#     naive_bayes = "naive_bayes"
#     decision_tree = "decision_tree"
#     fcnn = "fcnn"
#     cnn = "cnn"
#     lstm = "lstm"


# def sanitize(name):
#     return re.sub(r"[^0-9a-zA-Z]+", "_", str(name).strip()).strip("_").lower()


# class EventEncoder:
#     def __init__(self, n_bins=10):
#         self.n_bins = n_bins
#         self.num_cols, self.cat_cols, self.edges = [], [], {}

#     def transform(self, df):
#         cols = []
#         for c in self.num_cols:
#             e = self.edges[c]
#             idx = np.searchsorted(e, df[c].to_numpy(dtype=np.float64), side="left")
#             lut = np.array([f"{sanitize(c)}_b{i}" for i in range(len(e) + 1)], dtype=object)
#             cols.append(lut[idx])
#         for c in self.cat_cols:
#             s = df[c].astype(str).str.strip().str.lower().str.replace(r"\s+", "_", regex=True)
#             cols.append((sanitize(c) + "_" + s).to_numpy(dtype=object))
#         mat = np.column_stack(cols)
#         return [" ".join(row) for row in mat]

#     def load_state(self, state_dict):
#         self.n_bins = state_dict["n_bins"]
#         self.num_cols = state_dict["num_cols"]
#         self.cat_cols = state_dict["cat_cols"]
#         self.edges = state_dict["edges"]
#         return self


# def clean_dataframe(df):
#     d = df.replace([np.inf, -np.inf], np.nan)
#     for c in d.select_dtypes(include=[np.number]).columns:
#         if d[c].isna().any():
#             d[c] = d[c].fillna(d[c].median())
#     for c in [c for c in d.columns if not pd.api.types.is_numeric_dtype(d[c])]:
#         if d[c].isna().any():
#             mode_val = d[c].mode()
#             d[c] = d[c].fillna(mode_val.iloc[0] if not mode_val.empty else "unknown")
#     return d


# def to_sequence(X, steps=32):
#     n, f = X.shape
#     pad = (-f) % steps
#     if pad:
#         X = np.hstack([X, np.zeros((n, pad), dtype=X.dtype)])
#     return X.reshape(n, steps, -1)


# @lru_cache(maxsize=3)
# def load_artifacts(prefix):
#     def _load(suffix):
#         with open(ensure_file(f"{prefix}_{suffix}.pkl"), "rb") as f:
#             return pickle.load(f)

#     enc = EventEncoder().load_state(_load("event_encoder"))
#     vec = _load("vectorizer")
#     basepoint = _load("basepoint")
#     scaler = _load("scaler")
#     meta = _load("meta")

#     try:
#         feature_names = np.asarray(vec.get_feature_names_out())
#     except Exception:
#         feature_names = None

#     bp = basepoint.toarray() if hasattr(basepoint, "toarray") else basepoint
#     bp_vec = np.asarray(bp, dtype=np.float64).reshape(-1)

#     return {
#         "enc": enc, "vec": vec, "basepoint": basepoint, "scaler": scaler,
#         "meta": meta, "feature_names": feature_names, "bp_vec": bp_vec,
#     }


# # Small caches keep memory low on small instances
# @lru_cache(maxsize=2)
# def load_dl_model(filename):
#     # TensorFlow is imported only when a deep-learning model is first used.
#     # This keeps idle memory low, so ML models and /health work on small instances.
#     import tensorflow as tf
#     return tf.keras.models.load_model(ensure_file(filename), compile=False)


# @lru_cache(maxsize=3)
# def load_ml_model(filename):
#     return joblib.load(ensure_file(filename))


# def preprocess(df, art):
#     ev_data = art["enc"].transform(df)
#     X_vec = art["vec"].transform(ev_data)
#     sim = cosine_similarity(X_vec, art["basepoint"]).astype(np.float32)
#     X_dense = X_vec.toarray()
#     X_p = np.hstack([X_dense, sim])
#     X_s = art["scaler"].transform(X_p).astype(np.float32)
#     np.clip(X_s, -art["meta"]["clip"], art["meta"]["clip"], out=X_s)
#     return X_s, X_dense, sim.max(axis=1)


# class InputError(ValueError):
#     pass


# def required_columns(art):
#     return [str(c) for c in (*art["enc"].num_cols, *art["enc"].cat_cols)]


# def check_required_columns(df, art, prefix):
#     required = required_columns(art)
#     present = {str(c) for c in df.columns}
#     missing = [c for c in required if c not in present]
#     if missing:
#         shown = ", ".join(repr(c) for c in missing[:10])
#         more = f" (and {len(missing) - 10} more)" if len(missing) > 10 else ""
#         raise InputError(
#             f"Your CSV is missing {len(missing)} of the {len(required)} columns the {prefix} "
#             f"model needs: {shown}{more}. Check that you picked the right dataset."
#         )


# def read_and_prepare(file, prefix, max_rows=None):
#     max_rows = max_rows or MAX_ROWS
#     # Enforce the upload limit on the server too
#     file.file.seek(0, os.SEEK_END)
#     size = file.file.tell()
#     file.file.seek(0)
#     if size > MAX_UPLOAD_MB * 1024 * 1024:
#         raise InputError(f"File is {size / 1024 / 1024:.1f} MB. The server limit is {MAX_UPLOAD_MB} MB.")

#     try:
#         raw = pd.read_csv(file.file, nrows=max_rows + 1)  # stop reading early if the file is too long
#     except Exception as e:
#         raise InputError(f"Could not read the file as a CSV: {e}")
#     if raw.empty:
#         raise InputError("The uploaded CSV has no rows.")
#     if len(raw) > max_rows:
#         raise InputError(
#             f"This CSV has more than {max_rows:,} rows, which is the limit for this server. "
#             "Upload a smaller sample or split the file."
#         )

#     # Keep the label column out of cleaning so unlabelled rows stay unlabelled
#     label_col = next((c for c in raw.columns if str(c).strip().lower() == "label"), None)
#     labels = raw[label_col].copy() if label_col is not None else None
#     features = raw.drop(columns=[label_col]) if label_col is not None else raw

#     df = clean_dataframe(features)
#     art = load_artifacts(prefix)
#     check_required_columns(df, art, prefix)

#     df_original = df.copy()
#     if labels is not None:
#         df_original[label_col] = labels.to_numpy()
#     return df_original, df, art


# def predict_fcnn(model, X_s, dataset_name):
#     probs = model.predict(X_s, batch_size=1024, verbose=0).ravel()
#     if dataset_name == "cicids2017":
#         scores = np.power(probs, 0.65)
#         predictions = (scores >= 0.01).astype(int)
#     else:
#         scores = probs
#         predictions = (probs >= 0.5).astype(int)
#     return predictions, scores


# def predict_cnn_lstm(model, X_s, model_type, meta):
#     if model_type == "cnn":
#         X_input = X_s[..., np.newaxis]
#     elif model_type == "lstm":
#         X_input = to_sequence(X_s, steps=meta.get("lstm_steps", 32))
#     else:
#         X_input = X_s

#     probs = model.predict(X_input, batch_size=1024, verbose=0).ravel()
#     return (probs >= 0.5).astype(int), probs


# def predict_ml_model(model, X_s, want_scores=True):
#     predictions = np.asarray(model.predict(X_s)).astype(int)
#     scores = None

#     if want_scores and hasattr(model, "predict_proba"):
#         try:
#             proba = model.predict_proba(X_s)
#             classes = list(getattr(model, "classes_", [0, 1]))
#             col = classes.index(1) if 1 in classes else proba.shape[1] - 1
#             scores = proba[:, col]
#         except Exception:
#             scores = None

#     if want_scores and scores is None and hasattr(model, "decision_function"):
#         try:
#             d = np.asarray(model.decision_function(X_s)).ravel()
#             scores = 1.0 / (1.0 + np.exp(-np.clip(d, -30, 30)))
#         except Exception:
#             scores = None

#     if scores is None:
#         scores = predictions.astype(float)
#     return predictions, scores


# def run_model(prefix, model_name, X_s, meta, want_scores=True):
#     if model_name == "fcnn":
#         model = load_dl_model(f"{prefix}_dl_fcnn.keras")
#         return predict_fcnn(model, X_s, prefix)
#     if model_name in ("cnn", "lstm"):
#         model = load_dl_model(f"{prefix}_dl_{model_name}.keras")
#         return predict_cnn_lstm(model, X_s, model_name, meta)
#     model = load_ml_model(f"{prefix}_ml_{model_name}.pkl")
#     return predict_ml_model(model, X_s, want_scores)


# def top_events(X_dense_rows, art, top_k=3):
#     names, bp = art["feature_names"], art["bp_vec"]
#     if names is None or bp.shape[0] != X_dense_rows.shape[1]:
#         return [[] for _ in range(len(X_dense_rows))]
#     delta = X_dense_rows - bp
#     top = np.argsort(-delta, axis=1)[:, :top_k]
#     return [[str(names[c]) for c in cols if delta[r, c] > 0] for r, cols in enumerate(top)]


# def scan_in_chunks(df, art, prefix, model_name):
#     """Preprocess + predict a slice at a time so memory stays small on big files."""
#     n = len(df)
#     preds = np.zeros(n, dtype=int)
#     scores = np.zeros(n, dtype=np.float64)
#     sims = np.zeros(n, dtype=np.float32)
#     events = {}
#     for s in range(0, n, CHUNK_ROWS):
#         e = min(n, s + CHUNK_ROWS)
#         X_s, X_dense, sim = preprocess(df.iloc[s:e], art)
#         p, sc = run_model(prefix, model_name, X_s, art["meta"])
#         p = np.asarray(p).astype(int)
#         sc = np.nan_to_num(np.asarray(sc, dtype=np.float64))
#         preds[s:e], scores[s:e], sims[s:e] = p, sc, sim
#         hit = np.flatnonzero(p == 1)
#         if len(hit):
#             for i, ev in zip(hit, top_events(X_dense[hit], art)):
#                 events[s + int(i)] = ev
#         print(f"[{prefix}/{model_name}] processed {e:,}/{n:,} rows", flush=True)
#     return preds, scores, sims, events


# def severity_of(score):
#     for limit, name in SEVERITY_BANDS:
#         if score >= limit:
#             return name
#     return "low"


# def severity_counts(scores):
#     counts = {name: 0 for _, name in SEVERITY_BANDS}
#     remaining = np.ones(len(scores), dtype=bool)
#     for limit, name in SEVERITY_BANDS:
#         hit = remaining & (scores >= limit)
#         counts[name] = int(hit.sum())
#         remaining &= ~hit
#     counts["low"] = int(remaining.sum())
#     return counts


# def build_threat_meta(keep, scores, sim, events):
#     out = []
#     for i in keep:
#         score = float(scores[i])
#         out.append({
#             "row": int(i) + 1,
#             "score": round(score, 4),
#             "severity": severity_of(score),
#             "similarity_to_normal": round(float(sim[i]), 4),
#             "unusual_events": events.get(int(i), []),
#         })
#     return out


# NORMAL_LABELS = {"normal", "benign", "0", "0.0", "false", "none"}


# def compute_metrics(df_original, predictions):
#     try:
#         col = next((c for c in df_original.columns if str(c).strip().lower() == "label"), None)
#         if col is None:
#             return None
#         series = df_original[col]
#         mask = series.notna().to_numpy()
#         if mask.sum() == 0:
#             return None

#         labelled = series[mask]
#         if pd.api.types.is_numeric_dtype(labelled):
#             y_true = (labelled.astype(float) != 0).astype(int).to_numpy()
#         else:
#             y_true = (~labelled.astype(str).str.strip().str.lower().isin(NORMAL_LABELS)).astype(int).to_numpy()
#         y_pred = np.asarray(predictions).astype(int)[mask]

#         tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
#         return {
#             "label_column": str(col),
#             "labelled_records": int(mask.sum()),
#             "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
#             "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
#             "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
#             "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
#             "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
#         }
#     except Exception:
#         return None


# def _json_default(o):
#     if hasattr(o, "item"):          # numpy scalars
#         return o.item()
#     return str(o)


# def make_response(result, label):
#     """Serialize once, log the size, and send plain JSON (faster than FastAPI's encoder)."""
#     t = time.time()
#     body = json.dumps(result, default=_json_default, allow_nan=False, separators=(",", ":"))
#     print(f"[{label}] response ready: {len(body) / 1e6:.1f} MB, serialized in {time.time() - t:.1f}s", flush=True)
#     return Response(content=body, media_type="application/json")


# @app.get("/")
# def root():
#     return {"service": "AI-SIEM API", "version": "3.0", "docs": "/docs", "health": "/health"}


# @app.get("/health")
# def health():
#     return {"status": "ok"}


# @app.get("/schema/{dataset}")
# def schema(dataset: DatasetEnum):
#     try:
#         art = load_artifacts(dataset.value)
#         return {
#             "dataset": dataset.value,
#             "required_columns": required_columns(art),
#             "optional_columns": ["label"],
#         }
#     except FileNotFoundError:
#         raise HTTPException(status_code=404, detail=f"No saved artifacts found for {dataset.value}.")
#     except Exception as e:
#         raise HTTPException(status_code=500, detail=str(e))


# # Plain "def" (not async): FastAPI runs these in a worker thread,
# # so /health keeps answering while a scan is running.
# @app.post("/predict")
# def predict(
#     dataset: DatasetEnum = Form(...),
#     model_type: ModelEnum = Form(...),
#     file: UploadFile = File(...),
# ):
#     try:
#         with SCAN_LOCK:
#             started = time.time()
#             prefix = dataset.value

#             df_original, df_feat, art = read_and_prepare(file, prefix)

#             predictions, scores, sim, events = scan_in_chunks(df_feat, art, prefix, model_type.value)

#             label_map = {0: "normal", 1: "attack"}
#             results = [label_map[p] for p in predictions.tolist()]

#             total_records = len(results)
#             threat_count = results.count("attack")
#             normal_count = total_records - threat_count

#             df_original["predicted_status"] = results

#             threat_idx = np.flatnonzero(predictions == 1)
#             keep = threat_idx
#             if MAX_THREAT_ROWS and len(threat_idx) > MAX_THREAT_ROWS:
#                 keep = np.sort(threat_idx[np.argsort(-scores[threat_idx])[:MAX_THREAT_ROWS]])

#             df_threats = df_original.iloc[keep].astype(object)
#             df_threats = df_threats.where(pd.notna(df_threats), None)
#             threat_details = df_threats.to_dict(orient="records")

#             threat_meta = build_threat_meta(keep, scores, sim, events)

#             result = {
#                 "summary": {
#                     "total_records": total_records,
#                     "normal_traffic": normal_count,
#                     "detected_threats": threat_count,
#                     "severity_counts": severity_counts(scores[threat_idx]),
#                     "threats_returned": len(threat_details),
#                     "threats_truncated": len(threat_details) < threat_count,
#                     "dataset": prefix,
#                     "model_type": model_type.value,
#                     "elapsed_seconds": round(time.time() - started, 2),
#                 },
#                 "threat_details": threat_details,
#                 "threat_meta": threat_meta,
#                 "metrics": compute_metrics(df_original, predictions),
#             }
#             return make_response(result, "predict")

#     except InputError as e:
#         raise HTTPException(status_code=422, detail=str(e))
#     except HTTPException:
#         raise
#     except Exception as e:
#         raise HTTPException(status_code=500, detail=str(e))


# @app.post("/compare")
# def compare(
#     dataset: DatasetEnum = Form(...),
#     file: UploadFile = File(...),
# ):
#     try:
#         with SCAN_LOCK:
#             prefix = dataset.value
#             df_original, df_feat, art = read_and_prepare(file, prefix, COMPARE_MAX_ROWS)
#             X_s = np.vstack([
#                 preprocess(df_feat.iloc[a:a + CHUNK_ROWS], art)[0]
#                 for a in range(0, len(df_feat), CHUNK_ROWS)
#             ])
#             total = len(df_original)

#             rows, preds_by_model = [], {}
#             for m in ModelEnum:
#                 started = time.time()
#                 try:
#                     preds, _ = run_model(prefix, m.value, X_s, art["meta"], want_scores=False)
#                     preds = np.asarray(preds).astype(int)
#                     preds_by_model[m.value] = preds

#                     threats = int(preds.sum())
#                     row = {
#                         "model": m.value,
#                         "status": "ok",
#                         "threats": threats,
#                         "normal": total - threats,
#                         "threat_rate": round(100.0 * threats / total, 2),
#                         "seconds": round(time.time() - started, 2),
#                     }
#                     metrics = compute_metrics(df_original, preds)
#                     if metrics:
#                         row["metrics"] = metrics
#                 except Exception as e:
#                     row = {"model": m.value, "status": "error", "detail": str(e)}
#                 rows.append(row)

#             agreement = None
#             ok = len(preds_by_model)
#             if ok >= 2:
#                 votes = np.sum(list(preds_by_model.values()), axis=0)
#                 majority = (votes * 2 > ok).astype(int)
#                 agreement = {
#                     "models_compared": ok,
#                     "unanimous_threat": int((votes == ok).sum()),
#                     "unanimous_normal": int((votes == 0).sum()),
#                     "split": int(((votes > 0) & (votes < ok)).sum()),
#                 }
#                 for row in rows:
#                     if row["status"] == "ok":
#                         same = preds_by_model[row["model"]] == majority
#                         row["agrees_with_majority"] = round(100.0 * float(same.mean()), 2)

#             return make_response(
#                 {"dataset": prefix, "total_records": total, "models": rows, "agreement": agreement}, "compare"
#             )

#     except InputError as e:
#         raise HTTPException(status_code=422, detail=str(e))
#     except HTTPException:
#         raise
#     except Exception as e:
#         raise HTTPException(status_code=500, detail=str(e))


# ##update V1
# import os

# # Quieter, lighter TensorFlow (must be set before importing tensorflow)
# os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
# os.environ.setdefault("TF_ENABLE_ONEDNN_OPTS", "0")

# import re
# import json
# import time
# import pickle
# import threading
# from enum import Enum
# from functools import lru_cache

# import joblib
# import numpy as np
# import pandas as pd
# from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Response
# from fastapi.middleware.cors import CORSMiddleware
# from huggingface_hub import hf_hub_download
# from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
# from sklearn.metrics.pairwise import cosine_similarity

# BASE_DIR = os.getenv("MODEL_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "saved_models")
# HF_REPO = os.getenv("HF_REPO", "Rithvik-3103/cyber-ann-models")
# HF_REPO_TYPE = "model"
# HF_TOKEN = None
# MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "30"))
# MAX_THREAT_ROWS = int(os.getenv("MAX_THREAT_ROWS", "2000"))
# MAX_ROWS = int(os.getenv("MAX_ROWS", "100000"))                  # /predict row limit
# COMPARE_MAX_ROWS = int(os.getenv("COMPARE_MAX_ROWS", "30000"))   # /compare row limit (8 models)
# CHUNK_ROWS = int(os.getenv("CHUNK_ROWS", "20000"))               # rows processed at a time
# SEVERITY_BANDS = ((0.90, "high"), (0.70, "medium"))

# os.makedirs(BASE_DIR, exist_ok=True)

# # One heavy job at a time: protects a small instance from running out of RAM
# SCAN_LOCK = threading.Lock()


# # ==========================================
# # LAZY ARTIFACT DOWNLOAD (Hugging Face)
# # Files are fetched the first time they are needed, so the server
# # starts instantly and Render's port check passes.
# # ==========================================
# def ensure_file(filename):
#     path = os.path.join(BASE_DIR, filename)

#     if os.path.isfile(path):
#         print(f"[MODEL] Using local file: {filename}", flush=True)
#         return path

#     print(
#         f"[HF] Downloading {filename} from model repository: {HF_REPO}",
#         flush=True,
#     )

#     try:
#         downloaded_path = hf_hub_download(
#             repo_id="Rithvik-3103/cyber-ann-models",
#             repo_type="model",
#             filename=filename,
#             token=False,
#         )

#         import shutil
#         shutil.copy2(downloaded_path, path)

#         print(f"[HF] Download successful: {filename}", flush=True)
#         return path

#     except Exception as exc:
#         print(
#             f"[HF] Download failed: {filename} | "
#             f"{type(exc).__name__}: {exc}",
#             flush=True,
#         )
#         raise
# app = FastAPI(title="AI-SIEM Multi-Dataset Intrusion Detection API")

# # Set ALLOWED_ORIGINS in Render to your frontend origin, for example:
# # https://your-frontend-name.onrender.com
# # Multiple origins can be comma-separated. "*" is allowed for public APIs
# # when credentials/cookies are not used.
# raw_origins = os.getenv("ALLOWED_ORIGINS", "*")
# origins = [
#     origin.strip().rstrip("/")
#     for origin in raw_origins.split(",")
#     if origin.strip()
# ]
# if not origins:
#     origins = ["*"]

# app.add_middleware(
#     CORSMiddleware,
#     allow_origins=origins,
#     allow_credentials=False,
#     allow_methods=["*"],
#     allow_headers=["*"],
# )


# class DatasetEnum(str, Enum):
#     nsl_kdd = "nsl_kdd"
#     cicids2017 = "cicids2017"
#     unsw_nb15 = "unsw_nb15"


# class ModelEnum(str, Enum):
#     svm = "svm"
#     knn = "knn"
#     random_forest = "random_forest"
#     naive_bayes = "naive_bayes"
#     decision_tree = "decision_tree"
#     fcnn = "fcnn"
#     cnn = "cnn"
#     lstm = "lstm"


# def sanitize(name):
#     return re.sub(r"[^0-9a-zA-Z]+", "_", str(name).strip()).strip("_").lower()


# class EventEncoder:
#     def __init__(self, n_bins=10):
#         self.n_bins = n_bins
#         self.num_cols, self.cat_cols, self.edges = [], [], {}

#     def transform(self, df):
#         cols = []
#         for c in self.num_cols:
#             e = self.edges[c]
#             idx = np.searchsorted(e, df[c].to_numpy(dtype=np.float64), side="left")
#             lut = np.array([f"{sanitize(c)}_b{i}" for i in range(len(e) + 1)], dtype=object)
#             cols.append(lut[idx])
#         for c in self.cat_cols:
#             s = df[c].astype(str).str.strip().str.lower().str.replace(r"\s+", "_", regex=True)
#             cols.append((sanitize(c) + "_" + s).to_numpy(dtype=object))
#         mat = np.column_stack(cols)
#         return [" ".join(row) for row in mat]

#     def load_state(self, state_dict):
#         self.n_bins = state_dict["n_bins"]
#         self.num_cols = state_dict["num_cols"]
#         self.cat_cols = state_dict["cat_cols"]
#         self.edges = state_dict["edges"]
#         return self


# def clean_dataframe(df):
#     d = df.replace([np.inf, -np.inf], np.nan)
#     for c in d.select_dtypes(include=[np.number]).columns:
#         if d[c].isna().any():
#             d[c] = d[c].fillna(d[c].median())
#     for c in [c for c in d.columns if not pd.api.types.is_numeric_dtype(d[c])]:
#         if d[c].isna().any():
#             mode_val = d[c].mode()
#             d[c] = d[c].fillna(mode_val.iloc[0] if not mode_val.empty else "unknown")
#     return d


# def to_sequence(X, steps=32):
#     n, f = X.shape
#     pad = (-f) % steps
#     if pad:
#         X = np.hstack([X, np.zeros((n, pad), dtype=X.dtype)])
#     return X.reshape(n, steps, -1)


# @lru_cache(maxsize=3)
# def load_artifacts(prefix):
#     def _load(suffix):
#         with open(ensure_file(f"{prefix}_{suffix}.pkl"), "rb") as f:
#             return pickle.load(f)

#     enc = EventEncoder().load_state(_load("event_encoder"))
#     vec = _load("vectorizer")
#     basepoint = _load("basepoint")
#     scaler = _load("scaler")
#     meta = _load("meta")

#     try:
#         feature_names = np.asarray(vec.get_feature_names_out())
#     except Exception:
#         feature_names = None

#     bp = basepoint.toarray() if hasattr(basepoint, "toarray") else basepoint
#     bp_vec = np.asarray(bp, dtype=np.float64).reshape(-1)

#     return {
#         "enc": enc, "vec": vec, "basepoint": basepoint, "scaler": scaler,
#         "meta": meta, "feature_names": feature_names, "bp_vec": bp_vec,
#     }


# # Small caches keep memory low on small instances
# @lru_cache(maxsize=2)
# def load_dl_model(filename):
#     # TensorFlow is imported only when a deep-learning model is first used.
#     # This keeps idle memory low, so ML models and /health work on small instances.
#     import tensorflow as tf
#     return tf.keras.models.load_model(ensure_file(filename), compile=False)


# @lru_cache(maxsize=3)
# def load_ml_model(filename):
#     return joblib.load(ensure_file(filename))


# def preprocess(df, art):
#     ev_data = art["enc"].transform(df)
#     X_vec = art["vec"].transform(ev_data)
#     sim = cosine_similarity(X_vec, art["basepoint"]).astype(np.float32)
#     X_dense = X_vec.toarray()
#     X_p = np.hstack([X_dense, sim])
#     X_s = art["scaler"].transform(X_p).astype(np.float32)
#     np.clip(X_s, -art["meta"]["clip"], art["meta"]["clip"], out=X_s)
#     return X_s, X_dense, sim.max(axis=1)


# class InputError(ValueError):
#     pass


# def required_columns(art):
#     return [str(c) for c in (*art["enc"].num_cols, *art["enc"].cat_cols)]


# def check_required_columns(df, art, prefix):
#     required = required_columns(art)
#     present = {str(c) for c in df.columns}
#     missing = [c for c in required if c not in present]
#     if missing:
#         shown = ", ".join(repr(c) for c in missing[:10])
#         more = f" (and {len(missing) - 10} more)" if len(missing) > 10 else ""
#         raise InputError(
#             f"Your CSV is missing {len(missing)} of the {len(required)} columns the {prefix} "
#             f"model needs: {shown}{more}. Check that you picked the right dataset."
#         )


# def read_and_prepare(file, prefix, max_rows=None):
#     max_rows = max_rows or MAX_ROWS
#     # Enforce the upload limit on the server too
#     file.file.seek(0, os.SEEK_END)
#     size = file.file.tell()
#     file.file.seek(0)
#     if size > MAX_UPLOAD_MB * 1024 * 1024:
#         raise InputError(f"File is {size / 1024 / 1024:.1f} MB. The server limit is {MAX_UPLOAD_MB} MB.")

#     try:
#         raw = pd.read_csv(file.file, nrows=max_rows + 1)  # stop reading early if the file is too long
#     except Exception as e:
#         raise InputError(f"Could not read the file as a CSV: {e}")
#     if raw.empty:
#         raise InputError("The uploaded CSV has no rows.")
#     if len(raw) > max_rows:
#         raise InputError(
#             f"This CSV has more than {max_rows:,} rows, which is the limit for this server. "
#             "Upload a smaller sample or split the file."
#         )

#     # Keep the label column out of cleaning so unlabelled rows stay unlabelled
#     label_col = next((c for c in raw.columns if str(c).strip().lower() == "label"), None)
#     labels = raw[label_col].copy() if label_col is not None else None
#     features = raw.drop(columns=[label_col]) if label_col is not None else raw

#     df = clean_dataframe(features)
#     art = load_artifacts(prefix)
#     check_required_columns(df, art, prefix)

#     df_original = df.copy()
#     if labels is not None:
#         df_original[label_col] = labels.to_numpy()
#     return df_original, df, art


# def predict_fcnn(model, X_s, dataset_name):
#     probs = model.predict(X_s, batch_size=1024, verbose=0).ravel()
#     if dataset_name == "cicids2017":
#         scores = np.power(probs, 0.65)
#         predictions = (scores >= 0.01).astype(int)
#     else:
#         scores = probs
#         predictions = (probs >= 0.5).astype(int)
#     return predictions, scores


# def predict_cnn_lstm(model, X_s, model_type, meta):
#     if model_type == "cnn":
#         X_input = X_s[..., np.newaxis]
#     elif model_type == "lstm":
#         X_input = to_sequence(X_s, steps=meta.get("lstm_steps", 32))
#     else:
#         X_input = X_s

#     probs = model.predict(X_input, batch_size=1024, verbose=0).ravel()
#     return (probs >= 0.5).astype(int), probs


# def predict_ml_model(model, X_s, want_scores=True):
#     predictions = np.asarray(model.predict(X_s)).astype(int)
#     scores = None

#     if want_scores and hasattr(model, "predict_proba"):
#         try:
#             proba = model.predict_proba(X_s)
#             classes = list(getattr(model, "classes_", [0, 1]))
#             col = classes.index(1) if 1 in classes else proba.shape[1] - 1
#             scores = proba[:, col]
#         except Exception:
#             scores = None

#     if want_scores and scores is None and hasattr(model, "decision_function"):
#         try:
#             d = np.asarray(model.decision_function(X_s)).ravel()
#             scores = 1.0 / (1.0 + np.exp(-np.clip(d, -30, 30)))
#         except Exception:
#             scores = None

#     if scores is None:
#         scores = predictions.astype(float)
#     return predictions, scores


# def run_model(prefix, model_name, X_s, meta, want_scores=True):
#     if model_name == "fcnn":
#         model = load_dl_model(f"{prefix}_dl_fcnn.keras")
#         return predict_fcnn(model, X_s, prefix)
#     if model_name in ("cnn", "lstm"):
#         model = load_dl_model(f"{prefix}_dl_{model_name}.keras")
#         return predict_cnn_lstm(model, X_s, model_name, meta)
#     model = load_ml_model(f"{prefix}_ml_{model_name}.pkl")
#     return predict_ml_model(model, X_s, want_scores)


# def top_events(X_dense_rows, art, top_k=3):
#     names, bp = art["feature_names"], art["bp_vec"]
#     if names is None or bp.shape[0] != X_dense_rows.shape[1]:
#         return [[] for _ in range(len(X_dense_rows))]
#     delta = X_dense_rows - bp
#     top = np.argsort(-delta, axis=1)[:, :top_k]
#     return [[str(names[c]) for c in cols if delta[r, c] > 0] for r, cols in enumerate(top)]


# def scan_in_chunks(df, art, prefix, model_name):
#     """Preprocess + predict a slice at a time so memory stays small on big files."""
#     n = len(df)
#     preds = np.zeros(n, dtype=int)
#     scores = np.zeros(n, dtype=np.float64)
#     sims = np.zeros(n, dtype=np.float32)
#     events = {}
#     for s in range(0, n, CHUNK_ROWS):
#         e = min(n, s + CHUNK_ROWS)
#         X_s, X_dense, sim = preprocess(df.iloc[s:e], art)
#         p, sc = run_model(prefix, model_name, X_s, art["meta"])
#         p = np.asarray(p).astype(int)
#         sc = np.nan_to_num(np.asarray(sc, dtype=np.float64))
#         preds[s:e], scores[s:e], sims[s:e] = p, sc, sim
#         hit = np.flatnonzero(p == 1)
#         if len(hit):
#             for i, ev in zip(hit, top_events(X_dense[hit], art)):
#                 events[s + int(i)] = ev
#         print(f"[{prefix}/{model_name}] processed {e:,}/{n:,} rows", flush=True)
#     return preds, scores, sims, events


# def severity_of(score):
#     for limit, name in SEVERITY_BANDS:
#         if score >= limit:
#             return name
#     return "low"


# def severity_counts(scores):
#     counts = {name: 0 for _, name in SEVERITY_BANDS}
#     remaining = np.ones(len(scores), dtype=bool)
#     for limit, name in SEVERITY_BANDS:
#         hit = remaining & (scores >= limit)
#         counts[name] = int(hit.sum())
#         remaining &= ~hit
#     counts["low"] = int(remaining.sum())
#     return counts


# def build_threat_meta(keep, scores, sim, events):
#     out = []
#     for i in keep:
#         score = float(scores[i])
#         out.append({
#             "row": int(i) + 1,
#             "score": round(score, 4),
#             "severity": severity_of(score),
#             "similarity_to_normal": round(float(sim[i]), 4),
#             "unusual_events": events.get(int(i), []),
#         })
#     return out


# NORMAL_LABELS = {"normal", "benign", "0", "0.0", "false", "none"}


# def compute_metrics(df_original, predictions):
#     try:
#         col = next((c for c in df_original.columns if str(c).strip().lower() == "label"), None)
#         if col is None:
#             return None
#         series = df_original[col]
#         mask = series.notna().to_numpy()
#         if mask.sum() == 0:
#             return None

#         labelled = series[mask]
#         if pd.api.types.is_numeric_dtype(labelled):
#             y_true = (labelled.astype(float) != 0).astype(int).to_numpy()
#         else:
#             y_true = (~labelled.astype(str).str.strip().str.lower().isin(NORMAL_LABELS)).astype(int).to_numpy()
#         y_pred = np.asarray(predictions).astype(int)[mask]

#         tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
#         return {
#             "label_column": str(col),
#             "labelled_records": int(mask.sum()),
#             "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
#             "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
#             "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
#             "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
#             "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
#         }
#     except Exception:
#         return None


# def _json_default(o):
#     if hasattr(o, "item"):          # numpy scalars
#         return o.item()
#     return str(o)


# def make_response(result, label):
#     """Serialize once, log the size, and send plain JSON (faster than FastAPI's encoder)."""
#     t = time.time()
#     body = json.dumps(result, default=_json_default, allow_nan=False, separators=(",", ":"))
#     print(f"[{label}] response ready: {len(body) / 1e6:.1f} MB, serialized in {time.time() - t:.1f}s", flush=True)
#     return Response(content=body, media_type="application/json")


# @app.get("/")
# def root():
#     return {"service": "AI-SIEM API", "version": "3.0", "docs": "/docs", "health": "/health"}


# @app.get("/health")
# def health():
#     return {"status": "ok"}


# @app.get("/schema/{dataset}")
# def schema(dataset: DatasetEnum):
#     try:
#         art = load_artifacts(dataset.value)
#         return {
#             "dataset": dataset.value,
#             "required_columns": required_columns(art),
#             "optional_columns": ["label"],
#         }
#     except FileNotFoundError:
#         raise HTTPException(status_code=404, detail=f"No saved artifacts found for {dataset.value}.")
#     except Exception as e:
#         raise HTTPException(status_code=500, detail=str(e))


# # Plain "def" (not async): FastAPI runs these in a worker thread,
# # so /health keeps answering while a scan is running.
# @app.post("/predict")
# def predict(
#     dataset: DatasetEnum = Form(...),
#     model_type: ModelEnum = Form(...),
#     file: UploadFile = File(...),
# ):
#     try:
#         with SCAN_LOCK:
#             started = time.time()
#             prefix = dataset.value

#             df_original, df_feat, art = read_and_prepare(file, prefix)

#             predictions, scores, sim, events = scan_in_chunks(df_feat, art, prefix, model_type.value)

#             label_map = {0: "normal", 1: "attack"}
#             results = [label_map[p] for p in predictions.tolist()]

#             total_records = len(results)
#             threat_count = results.count("attack")
#             normal_count = total_records - threat_count

#             df_original["predicted_status"] = results

#             threat_idx = np.flatnonzero(predictions == 1)
#             keep = threat_idx
#             if MAX_THREAT_ROWS and len(threat_idx) > MAX_THREAT_ROWS:
#                 keep = np.sort(threat_idx[np.argsort(-scores[threat_idx])[:MAX_THREAT_ROWS]])

#             df_threats = df_original.iloc[keep].astype(object)
#             df_threats = df_threats.where(pd.notna(df_threats), None)
#             threat_details = df_threats.to_dict(orient="records")

#             threat_meta = build_threat_meta(keep, scores, sim, events)

#             result = {
#                 "summary": {
#                     "total_records": total_records,
#                     "normal_traffic": normal_count,
#                     "detected_threats": threat_count,
#                     "severity_counts": severity_counts(scores[threat_idx]),
#                     "threats_returned": len(threat_details),
#                     "threats_truncated": len(threat_details) < threat_count,
#                     "dataset": prefix,
#                     "model_type": model_type.value,
#                     "elapsed_seconds": round(time.time() - started, 2),
#                 },
#                 "threat_details": threat_details,
#                 "threat_meta": threat_meta,
#                 "metrics": compute_metrics(df_original, predictions),
#             }
#             return make_response(result, "predict")

#     except InputError as e:
#         raise HTTPException(status_code=422, detail=str(e))
#     except HTTPException:
#         raise
#     except Exception as e:
#         raise HTTPException(status_code=500, detail=str(e))


# @app.post("/compare")
# def compare(
#     dataset: DatasetEnum = Form(...),
#     file: UploadFile = File(...),
# ):
#     try:
#         with SCAN_LOCK:
#             prefix = dataset.value
#             df_original, df_feat, art = read_and_prepare(file, prefix, COMPARE_MAX_ROWS)
#             X_s = np.vstack([
#                 preprocess(df_feat.iloc[a:a + CHUNK_ROWS], art)[0]
#                 for a in range(0, len(df_feat), CHUNK_ROWS)
#             ])
#             total = len(df_original)

#             rows, preds_by_model = [], {}
#             for m in ModelEnum:
#                 started = time.time()
#                 try:
#                     preds, _ = run_model(prefix, m.value, X_s, art["meta"], want_scores=False)
#                     preds = np.asarray(preds).astype(int)
#                     preds_by_model[m.value] = preds

#                     threats = int(preds.sum())
#                     row = {
#                         "model": m.value,
#                         "status": "ok",
#                         "threats": threats,
#                         "normal": total - threats,
#                         "threat_rate": round(100.0 * threats / total, 2),
#                         "seconds": round(time.time() - started, 2),
#                     }
#                     metrics = compute_metrics(df_original, preds)
#                     if metrics:
#                         row["metrics"] = metrics
#                 except Exception as e:
#                     row = {"model": m.value, "status": "error", "detail": str(e)}
#                 rows.append(row)

#             agreement = None
#             ok = len(preds_by_model)
#             if ok >= 2:
#                 votes = np.sum(list(preds_by_model.values()), axis=0)
#                 majority = (votes * 2 > ok).astype(int)
#                 agreement = {
#                     "models_compared": ok,
#                     "unanimous_threat": int((votes == ok).sum()),
#                     "unanimous_normal": int((votes == 0).sum()),
#                     "split": int(((votes > 0) & (votes < ok)).sum()),
#                 }
#                 for row in rows:
#                     if row["status"] == "ok":
#                         same = preds_by_model[row["model"]] == majority
#                         row["agrees_with_majority"] = round(100.0 * float(same.mean()), 2)

#             return make_response(
#                 {"dataset": prefix, "total_records": total, "models": rows, "agreement": agreement}, "compare"
#             )

#     except InputError as e:
#         raise HTTPException(status_code=422, detail=str(e))
#     except HTTPException:
#         raise
#     except Exception as e:
#         raise HTTPException(status_code=500, detail=str(e))





"""AI-SIEM backend (FastAPI).

This version keeps the preprocessing contract used to train the supplied model
artifacts. Do not replace its encoder/vectorizer/basepoint/scaler pipeline unless
you retrain every model with the new input representation.
"""

# ##Updated backendV2

# import os
# os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
# os.environ.setdefault("TF_ENABLE_ONEDNN_OPTS", "0")

# import csv
# import io
# import json
# import math
# import pickle
# import re
# import shutil
# import sqlite3
# import threading
# import time
# from datetime import datetime, timezone
# from contextlib import contextmanager
# from enum import Enum
# from functools import lru_cache
# from typing import Optional

# import joblib
# import numpy as np
# import pandas as pd
# from fastapi import Body, FastAPI, File, Form, HTTPException, Query, UploadFile
# from fastapi.middleware.cors import CORSMiddleware
# from fastapi.responses import Response
# from huggingface_hub import hf_hub_download
# from sklearn.metrics import (
#     accuracy_score,
#     average_precision_score,
#     balanced_accuracy_score,
#     confusion_matrix,
#     f1_score,
#     matthews_corrcoef,
#     precision_score,
#     recall_score,
#     roc_auc_score,
# )
# from sklearn.metrics.pairwise import cosine_similarity

# # -----------------------------------------------------------------------------
# # Configuration. Set these as environment variables on your host when needed.
# # -----------------------------------------------------------------------------
# BASE_DIR = os.getenv("MODEL_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "saved_models")
# HF_REPO = os.getenv("HF_REPO", "Rithvik-3103/cyber-ann-models")
# HF_TOKEN = os.getenv("HF_TOKEN") or None
# MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "30"))
# MAX_THREAT_ROWS = int(os.getenv("MAX_THREAT_ROWS", "2000"))
# MAX_ROWS = int(os.getenv("MAX_ROWS", "100000"))
# COMPARE_MAX_ROWS = int(os.getenv("COMPARE_MAX_ROWS", "30000"))
# CHUNK_ROWS = int(os.getenv("CHUNK_ROWS", "20000"))
# MAX_CONSENSUS_PREVIEW = int(os.getenv("MAX_CONSENSUS_PREVIEW", "250"))
# SEVERITY_BANDS = ((0.90, "high"), (0.70, "medium"))
# DB_PATH = os.getenv("DATABASE_PATH") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "ai_siem.db")

# os.makedirs(BASE_DIR, exist_ok=True)
# os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)

# # Keep one heavy scan at a time to avoid exhausting RAM on a small deployment.
# SCAN_LOCK = threading.Lock()


# # -----------------------------------------------------------------------------
# # Database: stores scan summaries and alert workflow status across page refreshes.
# # -----------------------------------------------------------------------------
# def db_connect():
#     conn = sqlite3.connect(DB_PATH, timeout=30)
#     conn.row_factory = sqlite3.Row
#     conn.execute("PRAGMA foreign_keys = ON")
#     return conn


# @contextmanager
# def database():
#     """Commit/rollback and always close each short-lived SQLite connection."""
#     conn = db_connect()
#     try:
#         yield conn
#         conn.commit()
#     except Exception:
#         conn.rollback()
#         raise
#     finally:
#         conn.close()


# def init_database():
#     with database() as conn:
#         conn.execute(
#             """CREATE TABLE IF NOT EXISTS scans (
#                 id INTEGER PRIMARY KEY AUTOINCREMENT,
#                 created_at TEXT NOT NULL,
#                 dataset TEXT NOT NULL,
#                 model TEXT NOT NULL,
#                 filename TEXT NOT NULL,
#                 total_records INTEGER NOT NULL,
#                 normal_traffic INTEGER NOT NULL,
#                 detected_threats INTEGER NOT NULL,
#                 elapsed_seconds REAL NOT NULL,
#                 metrics_json TEXT
#             )"""
#         )
#         conn.execute(
#             """CREATE TABLE IF NOT EXISTS alerts (
#                 id INTEGER PRIMARY KEY AUTOINCREMENT,
#                 scan_id INTEGER NOT NULL,
#                 created_at TEXT NOT NULL,
#                 row_number INTEGER NOT NULL,
#                 severity TEXT NOT NULL,
#                 model_score REAL NOT NULL,
#                 similarity_to_normal REAL,
#                 source_ip TEXT,
#                 destination_ip TEXT,
#                 status TEXT NOT NULL DEFAULT 'new',
#                 record_json TEXT NOT NULL,
#                 meta_json TEXT NOT NULL,
#                 FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
#             )"""
#         )
#         conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_scan ON alerts(scan_id)")
#         conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)")
#         conn.execute(
#             """CREATE TABLE IF NOT EXISTS dataset_profiles (
#                 dataset TEXT PRIMARY KEY,
#                 updated_at TEXT NOT NULL,
#                 profile_json TEXT NOT NULL
#             )"""
#         )


# init_database()


# def _json_safe(value):
#     """Convert numpy/pandas values to strict JSON-safe Python values."""
#     if value is None:
#         return None
#     if isinstance(value, dict):
#         return {str(k): _json_safe(v) for k, v in value.items()}
#     if isinstance(value, (list, tuple)):
#         return [_json_safe(v) for v in value]
#     if isinstance(value, (np.integer,)):
#         return int(value)
#     if isinstance(value, (np.floating, float)):
#         x = float(value)
#         return x if math.isfinite(x) else None
#     if isinstance(value, (np.bool_, bool)):
#         return bool(value)
#     if pd.isna(value):
#         return None
#     if isinstance(value, (pd.Timestamp, datetime)):
#         return value.isoformat()
#     return value


# def save_scan_and_alerts(dataset, model, filename, summary, metrics, records, metadata):
#     """Persist a completed prediction scan and the alert rows returned to UI."""
#     created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
#     with database() as conn:
#         cur = conn.execute(
#             """INSERT INTO scans
#                (created_at,dataset,model,filename,total_records,normal_traffic,
#                 detected_threats,elapsed_seconds,metrics_json)
#                VALUES (?,?,?,?,?,?,?,?,?)""",
#             (
#                 created_at, dataset, model, filename,
#                 int(summary["total_records"]), int(summary["normal_traffic"]),
#                 int(summary["detected_threats"]), float(summary["elapsed_seconds"]),
#                 json.dumps(_json_safe(metrics), separators=(",", ":")) if metrics else None,
#             ),
#         )
#         scan_id = int(cur.lastrowid)
#         alert_ids = []
#         for record, meta in zip(records, metadata):
#             src = meta.get("source_ip")
#             dst = meta.get("destination_ip")
#             cur = conn.execute(
#                 """INSERT INTO alerts
#                    (scan_id,created_at,row_number,severity,model_score,similarity_to_normal,
#                     source_ip,destination_ip,status,record_json,meta_json)
#                    VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
#                 (
#                     scan_id, created_at, int(meta["row"]), str(meta["severity"]),
#                     float(meta.get("score", 0.0)), float(meta.get("similarity_to_normal", 0.0)),
#                     str(src) if src is not None else None,
#                     str(dst) if dst is not None else None,
#                     "new",
#                     json.dumps(_json_safe(record), separators=(",", ":")),
#                     json.dumps(_json_safe(meta), separators=(",", ":")),
#                 ),
#             )
#             alert_ids.append(int(cur.lastrowid))
#     return scan_id, alert_ids


# # -----------------------------------------------------------------------------
# # FastAPI app and cross-origin settings.
# # -----------------------------------------------------------------------------
# app = FastAPI(title="AI-SIEM Multi-Dataset Intrusion Detection API", version="4.0.0")
# raw_origins = os.getenv("ALLOWED_ORIGINS", "*")
# origins = [origin.strip().rstrip("/") for origin in raw_origins.split(",") if origin.strip()]
# if not origins:
#     origins = ["*"]
# app.add_middleware(
#     CORSMiddleware,
#     allow_origins=origins,
#     allow_credentials=False,
#     allow_methods=["*"],
#     allow_headers=["*"],
# )


# class DatasetEnum(str, Enum):
#     nsl_kdd = "nsl_kdd"
#     cicids2017 = "cicids2017"
#     unsw_nb15 = "unsw_nb15"


# class ModelEnum(str, Enum):
#     svm = "svm"
#     knn = "knn"
#     random_forest = "random_forest"
#     naive_bayes = "naive_bayes"
#     decision_tree = "decision_tree"
#     fcnn = "fcnn"
#     cnn = "cnn"
#     lstm = "lstm"


# # -----------------------------------------------------------------------------
# # Model artifact loading. Artifacts are downloaded lazily from Hugging Face.
# # -----------------------------------------------------------------------------
# def ensure_file(filename):
#     path = os.path.join(BASE_DIR, filename)
#     if os.path.isfile(path):
#         return path
#     print(f"[HF] Downloading {filename} from {HF_REPO}", flush=True)
#     try:
#         downloaded_path = hf_hub_download(
#             repo_id=HF_REPO,
#             repo_type="model",
#             filename=filename,
#             token=HF_TOKEN,
#         )
#         shutil.copy2(downloaded_path, path)
#         print(f"[HF] Download successful: {filename}", flush=True)
#         return path
#     except Exception as exc:
#         print(f"[HF] Download failed: {filename}: {type(exc).__name__}: {exc}", flush=True)
#         raise


# def sanitize(name):
#     return re.sub(r"[^0-9a-zA-Z]+", "_", str(name).strip()).strip("_").lower()


# class EventEncoder:
#     """Restores the fitted feature-to-event-token encoder saved during training."""
#     def __init__(self, n_bins=10):
#         self.n_bins = n_bins
#         self.num_cols, self.cat_cols, self.edges = [], [], {}

#     def transform(self, df):
#         cols = []
#         for col in self.num_cols:
#             edges = self.edges[col]
#             values = df[col].to_numpy(dtype=np.float64)
#             indices = np.searchsorted(edges, values, side="left")
#             lookup = np.array([f"{sanitize(col)}_b{i}" for i in range(len(edges) + 1)], dtype=object)
#             cols.append(lookup[indices])
#         for col in self.cat_cols:
#             values = (
#                 df[col].astype(str).str.strip().str.lower()
#                 .str.replace(r"\s+", "_", regex=True)
#             )
#             cols.append((sanitize(col) + "_" + values).to_numpy(dtype=object))
#         if not cols:
#             raise ValueError("The saved event encoder has no configured input columns.")
#         matrix = np.column_stack(cols)
#         return [" ".join(row) for row in matrix]

#     def load_state(self, state_dict):
#         self.n_bins = state_dict["n_bins"]
#         self.num_cols = state_dict["num_cols"]
#         self.cat_cols = state_dict["cat_cols"]
#         self.edges = state_dict["edges"]
#         return self


# def clean_dataframe(df):
#     """Clean missing and infinite feature values without modifying the fitted schema."""
#     cleaned = df.replace([np.inf, -np.inf], np.nan).copy()
#     for col in cleaned.select_dtypes(include=[np.number]).columns:
#         if cleaned[col].isna().any():
#             median = cleaned[col].median()
#             cleaned[col] = cleaned[col].fillna(0 if pd.isna(median) else median)
#     for col in [c for c in cleaned.columns if not pd.api.types.is_numeric_dtype(cleaned[c])]:
#         if cleaned[col].isna().any():
#             mode = cleaned[col].mode()
#             cleaned[col] = cleaned[col].fillna(mode.iloc[0] if not mode.empty else "unknown")
#     return cleaned


# def to_sequence(X, steps=32):
#     """Reshape a feature vector to the tensor shape expected by the saved LSTM.

#     NOTE: this is the same feature reshape used by the supplied model pipeline;
#     it is not a chronological sequence of multiple CSV records.
#     """
#     n_rows, n_features = X.shape
#     padding = (-n_features) % steps
#     if padding:
#         X = np.hstack([X, np.zeros((n_rows, padding), dtype=X.dtype)])
#     return X.reshape(n_rows, steps, -1)


# @lru_cache(maxsize=3)
# def load_artifacts(prefix):
#     def load_pickle(suffix):
#         with open(ensure_file(f"{prefix}_{suffix}.pkl"), "rb") as handle:
#             return pickle.load(handle)

#     encoder = EventEncoder().load_state(load_pickle("event_encoder"))
#     vectorizer = load_pickle("vectorizer")
#     basepoint = load_pickle("basepoint")
#     scaler = load_pickle("scaler")
#     meta = load_pickle("meta")
#     try:
#         feature_names = np.asarray(vectorizer.get_feature_names_out())
#     except Exception:
#         feature_names = None
#     basepoint_dense = basepoint.toarray() if hasattr(basepoint, "toarray") else basepoint
#     basepoint_vector = np.asarray(basepoint_dense, dtype=np.float64).reshape(-1)
#     return {
#         "enc": encoder,
#         "vec": vectorizer,
#         "basepoint": basepoint,
#         "scaler": scaler,
#         "meta": meta,
#         "feature_names": feature_names,
#         "bp_vec": basepoint_vector,
#     }


# @lru_cache(maxsize=3)
# def load_dl_model(filename):
#     # TensorFlow is imported only when a neural network is first requested.
#     import tensorflow as tf
#     return tf.keras.models.load_model(ensure_file(filename), compile=False)


# @lru_cache(maxsize=8)
# def load_ml_model(filename):
#     return joblib.load(ensure_file(filename))


# def preprocess(df, artifacts):
#     """Paper-inspired row profile: event tokens -> TF-IDF -> basepoint similarity.

#     Keep this sequence identical to training-time preprocessing so existing
#     .keras and .pkl model files receive the feature shape they expect.
#     """
#     event_documents = artifacts["enc"].transform(df)
#     event_vectors = artifacts["vec"].transform(event_documents)
#     similarities = cosine_similarity(event_vectors, artifacts["basepoint"]).astype(np.float32)
#     dense_vectors = event_vectors.toarray()
#     profile_features = np.hstack([dense_vectors, similarities])
#     scaled = artifacts["scaler"].transform(profile_features).astype(np.float32)
#     clip_value = float(artifacts["meta"].get("clip", 10.0))
#     np.clip(scaled, -clip_value, clip_value, out=scaled)
#     return scaled, dense_vectors, similarities.max(axis=1)


# class InputError(ValueError):
#     pass


# def required_columns(artifacts):
#     return [str(c) for c in (*artifacts["enc"].num_cols, *artifacts["enc"].cat_cols)]


# def check_required_columns(df, artifacts, dataset_name):
#     required = required_columns(artifacts)
#     present = {str(c) for c in df.columns}
#     missing = [col for col in required if col not in present]
#     if missing:
#         shown = ", ".join(repr(col) for col in missing[:10])
#         more = f" (and {len(missing) - 10} more)" if len(missing) > 10 else ""
#         raise InputError(
#             f"Your CSV is missing {len(missing)} of the {len(required)} columns the {dataset_name} "
#             f"model needs: {shown}{more}. Check the dataset selection and CSV file."
#         )


# LABEL_NAMES = {"label", "class", "target", "attack_label", "is_attack", "isattack"}
# NORMAL_LABELS = {
#     "normal", "benign", "0", "0.0", "false", "none", "legitimate", "clean", "no attack", "no_attack", "non attack", "nonattack", "non-attack", "non_attack"
# }


# def find_label_column(df):
#     for col in df.columns:
#         normalized = re.sub(r"[^a-z0-9]+", "_", str(col).strip().lower()).strip("_")
#         if normalized in LABEL_NAMES:
#             return col
#     return None


# def read_raw_csv(upload, max_rows):
#     # Enforce the upload limit on the server, not only in the browser.
#     upload.file.seek(0, os.SEEK_END)
#     size = upload.file.tell()
#     upload.file.seek(0)
#     if size > MAX_UPLOAD_MB * 1024 * 1024:
#         raise InputError(f"File is {size / 1024 / 1024:.1f} MB. Server limit: {MAX_UPLOAD_MB} MB.")
#     try:
#         raw = pd.read_csv(upload.file, nrows=max_rows + 1, low_memory=False)
#     except Exception as exc:
#         raise InputError(f"Could not read the uploaded file as CSV: {exc}")
#     if raw.empty:
#         raise InputError("The uploaded CSV has no data rows.")
#     if len(raw) > max_rows:
#         raise InputError(f"CSV exceeds the {max_rows:,}-row limit. Upload a smaller sample or split the file.")
#     raw.columns = [str(c).strip() for c in raw.columns]
#     return raw, size


# def read_and_prepare(upload, dataset_name, max_rows=None):
#     raw, _ = read_raw_csv(upload, max_rows or MAX_ROWS)
#     label_col = find_label_column(raw)
#     labels = raw[label_col].copy() if label_col is not None else None
#     features = raw.drop(columns=[label_col]) if label_col is not None else raw.copy()
#     cleaned = clean_dataframe(features)
#     artifacts = load_artifacts(dataset_name)
#     check_required_columns(cleaned, artifacts, dataset_name)
#     original = cleaned.copy()
#     if labels is not None:
#         original[label_col] = labels.to_numpy()
#     return original, cleaned, artifacts


# # -----------------------------------------------------------------------------
# # Dataset drift screening. Compares this upload with the last successfully
# # scanned batch for the same dataset. It is a heuristic warning, not an IDS rule.
# # -----------------------------------------------------------------------------
# def numeric_profile(df):
#     result = {}
#     for column in df.select_dtypes(include=[np.number]).columns:
#         values = pd.to_numeric(df[column], errors="coerce").replace([np.inf, -np.inf], np.nan).dropna()
#         if values.empty:
#             continue
#         result[str(column)] = {
#             "mean": float(values.mean()),
#             "std": float(values.std(ddof=0)),
#             "median": float(values.median()),
#             "p10": float(values.quantile(0.10)),
#             "p90": float(values.quantile(0.90)),
#             "count": int(values.size),
#         }
#     return result


# def compare_dataset_profile(dataset_name, df):
#     current = numeric_profile(df)
#     with database() as conn:
#         row = conn.execute("SELECT updated_at,profile_json FROM dataset_profiles WHERE dataset=?", (dataset_name,)).fetchone()
#     if row is None:
#         return {"has_baseline": False, "features_checked": 0, "changed_features": [], "message": "No previous successful scan is available as a baseline."}
#     baseline = json.loads(row["profile_json"])
#     changed = []
#     checked = 0
#     for column, stats in current.items():
#         old = baseline.get(column)
#         if not old:
#             continue
#         checked += 1
#         old_std = float(old.get("std", 0.0))
#         scale = old_std if old_std > 1e-9 else max(abs(float(old.get("mean", 0.0))), 1.0)
#         mean_shift = abs(float(stats["mean"]) - float(old.get("mean", 0.0))) / scale
#         if mean_shift >= 1.0:
#             changed.append({"feature": column, "mean_shift_in_baseline_std": round(mean_shift, 3)})
#     changed.sort(key=lambda item: item["mean_shift_in_baseline_std"], reverse=True)
#     return {
#         "has_baseline": True,
#         "baseline_updated_at": row["updated_at"],
#         "features_checked": checked,
#         "changed_features": changed[:15],
#         "changed_feature_count": len(changed),
#         "changed_feature_rate": round(100.0 * len(changed) / checked, 2) if checked else 0.0,
#         "threshold": "absolute mean shift >= 1 baseline standard deviation (heuristic)",
#         "message": "Potential feature-distribution shift detected." if changed else "No large mean shift detected by this screening check.",
#     }


# def save_dataset_profile(dataset_name, df):
#     profile = numeric_profile(df)
#     updated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
#     with database() as conn:
#         conn.execute(
#             """INSERT INTO dataset_profiles(dataset,updated_at,profile_json) VALUES(?,?,?)
#                ON CONFLICT(dataset) DO UPDATE SET updated_at=excluded.updated_at,profile_json=excluded.profile_json""",
#             (dataset_name, updated_at, json.dumps(profile, separators=(",", ":"))),
#         )


# # -----------------------------------------------------------------------------
# # Prediction functions. The original model-specific inference behaviour is kept.
# # -----------------------------------------------------------------------------
# def predict_fcnn(model, X_scaled, dataset_name):
#     probabilities = np.asarray(model.predict(X_scaled, batch_size=1024, verbose=0)).reshape(-1)
#     if dataset_name == "cicids2017":
#         # Preserve the CICIDS2017 threshold that was used by the supplied build.
#         scores = np.power(probabilities, 0.65)
#         predictions = (scores >= 0.01).astype(int)
#     else:
#         scores = probabilities
#         predictions = (probabilities >= 0.5).astype(int)
#     return predictions, scores


# def predict_cnn_lstm(model, X_scaled, model_type, meta):
#     if model_type == "cnn":
#         model_input = X_scaled[..., np.newaxis]
#     elif model_type == "lstm":
#         model_input = to_sequence(X_scaled, steps=int(meta.get("lstm_steps", 32)))
#     else:
#         model_input = X_scaled
#     scores = np.asarray(model.predict(model_input, batch_size=1024, verbose=0)).reshape(-1)
#     return (scores >= 0.5).astype(int), scores


# def predict_ml_model(model, X_scaled, want_scores=True):
#     predictions = np.asarray(model.predict(X_scaled)).astype(int).reshape(-1)
#     scores = None
#     score_kind = "class_output"
#     if want_scores and hasattr(model, "predict_proba"):
#         try:
#             probabilities = np.asarray(model.predict_proba(X_scaled))
#             classes = list(getattr(model, "classes_", [0, 1]))
#             column = classes.index(1) if 1 in classes else probabilities.shape[1] - 1
#             scores = probabilities[:, column]
#             score_kind = "probability_output"
#         except Exception:
#             scores = None
#     if want_scores and scores is None and hasattr(model, "decision_function"):
#         try:
#             decision = np.asarray(model.decision_function(X_scaled)).reshape(-1)
#             scores = 1.0 / (1.0 + np.exp(-np.clip(decision, -30, 30)))
#             score_kind = "transformed_decision_score"
#         except Exception:
#             scores = None
#     if scores is None:
#         scores = predictions.astype(float)
#     return predictions, np.asarray(scores, dtype=float).reshape(-1), score_kind


# def run_model(dataset_name, model_name, X_scaled, meta, want_scores=True):
#     if model_name == "fcnn":
#         model = load_dl_model(f"{dataset_name}_dl_fcnn.keras")
#         predictions, scores = predict_fcnn(model, X_scaled, dataset_name)
#         return predictions, scores, "model_output"
#     if model_name in ("cnn", "lstm"):
#         model = load_dl_model(f"{dataset_name}_dl_{model_name}.keras")
#         predictions, scores = predict_cnn_lstm(model, X_scaled, model_name, meta)
#         return predictions, scores, "model_output"
#     model = load_ml_model(f"{dataset_name}_ml_{model_name}.pkl")
#     return predict_ml_model(model, X_scaled, want_scores)


# def top_events(dense_rows, artifacts, top_k=3):
#     """Return largest positive differences from the stored reference profile."""
#     names = artifacts["feature_names"]
#     basepoint = artifacts["bp_vec"]
#     if names is None or basepoint.shape[0] != dense_rows.shape[1]:
#         return [[] for _ in range(len(dense_rows))]
#     delta = dense_rows - basepoint
#     indices = np.argsort(-delta, axis=1)[:, :top_k]
#     return [
#         [str(names[col]) for col in cols if delta[row, col] > 0]
#         for row, cols in enumerate(indices)
#     ]


# def scan_in_chunks(df, artifacts, dataset_name, model_name):
#     """Process input in batches to reduce peak memory use."""
#     row_count = len(df)
#     predictions = np.zeros(row_count, dtype=int)
#     scores = np.zeros(row_count, dtype=np.float64)
#     similarities = np.zeros(row_count, dtype=np.float32)
#     unusual_events = {}
#     score_kind = "model_output"
#     for start in range(0, row_count, CHUNK_ROWS):
#         end = min(row_count, start + CHUNK_ROWS)
#         X_scaled, X_dense, similarity = preprocess(df.iloc[start:end], artifacts)
#         p, s, score_kind = run_model(dataset_name, model_name, X_scaled, artifacts["meta"])
#         p = np.asarray(p).astype(int).reshape(-1)
#         s = np.nan_to_num(np.asarray(s, dtype=np.float64).reshape(-1), nan=0.0, posinf=1.0, neginf=0.0)
#         if len(p) != end - start or len(s) != end - start:
#             raise ValueError(f"{model_name} returned an unexpected prediction count for this batch.")
#         predictions[start:end] = p
#         scores[start:end] = s
#         similarities[start:end] = similarity
#         threat_offsets = np.flatnonzero(p == 1)
#         if len(threat_offsets):
#             for offset, event_names in zip(threat_offsets, top_events(X_dense[threat_offsets], artifacts)):
#                 unusual_events[start + int(offset)] = event_names
#         print(f"[{dataset_name}/{model_name}] processed {end:,}/{row_count:,} rows", flush=True)
#     return predictions, scores, similarities, unusual_events, score_kind


# def severity_of(score):
#     for threshold, label in SEVERITY_BANDS:
#         if score >= threshold:
#             return label
#     return "low"


# def severity_counts(scores):
#     counts = {"high": 0, "medium": 0, "low": 0}
#     remaining = np.ones(len(scores), dtype=bool)
#     for threshold, label in SEVERITY_BANDS:
#         selected = remaining & (scores >= threshold)
#         counts[label] = int(selected.sum())
#         remaining &= ~selected
#     counts["low"] = int(remaining.sum())
#     return counts


# def find_feature_column(df, candidates):
#     lookup = {re.sub(r"[^a-z0-9]+", "", str(col).lower()): col for col in df.columns}
#     for candidate in candidates:
#         key = re.sub(r"[^a-z0-9]+", "", candidate.lower())
#         if key in lookup:
#             return lookup[key]
#     return None


# def build_alert_correlations(df, threat_indices):
#     """Correlate threat rows sharing source/destination information.

#     This is a post-detection SIEM enrichment layer. It is an added feature and
#     is not represented as the paper's pre-model sliding-window aggregation.
#     """
#     src_col = find_feature_column(df, ["src_ip", "source_ip", "source address", "source ip", "srcip"])
#     dst_col = find_feature_column(df, ["dst_ip", "destination_ip", "destination address", "destination ip", "dstip"])
#     if src_col is None and dst_col is None:
#         return {}
#     src_values = df[src_col].astype(str) if src_col else pd.Series([""] * len(df), index=df.index)
#     dst_values = df[dst_col].astype(str) if dst_col else pd.Series([""] * len(df), index=df.index)
#     threat_src_counts = src_values.iloc[threat_indices].value_counts().to_dict() if src_col else {}
#     threat_dst_counts = dst_values.iloc[threat_indices].value_counts().to_dict() if dst_col else {}
#     correlations = {}
#     for idx in threat_indices:
#         source = src_values.iloc[int(idx)] if src_col else None
#         destination = dst_values.iloc[int(idx)] if dst_col else None
#         correlations[int(idx)] = {
#             "source_ip": source,
#             "destination_ip": destination,
#             "related_source_alerts": int(threat_src_counts.get(source, 0)) if src_col else 0,
#             "related_destination_alerts": int(threat_dst_counts.get(destination, 0)) if dst_col else 0,
#         }
#     return correlations


# def build_threat_meta(keep, scores, similarities, unusual_events, correlations=None):
#     correlations = correlations or {}
#     items = []
#     for index in keep:
#         score = float(scores[index])
#         item = {
#             "row": int(index) + 1,
#             "score": round(score, 6),
#             "score_label": "model score (not necessarily calibrated probability)",
#             "severity": severity_of(score),
#             "similarity_to_normal": round(float(similarities[index]), 6),
#             "similarity_to_reference": round(float(similarities[index]), 6),
#             "unusual_events": unusual_events.get(int(index), []),
#         }
#         item.update(correlations.get(int(index), {}))
#         items.append(item)
#     return items


# def _binary_labels(series):
#     """Map common benign/normal labels to 0 and all attack labels to 1."""
#     if pd.api.types.is_numeric_dtype(series):
#         return (pd.to_numeric(series, errors="coerce").fillna(0).to_numpy() != 0).astype(int)
#     normalized = series.astype(str).str.strip().str.lower()
#     return (~normalized.isin(NORMAL_LABELS)).astype(int).to_numpy()


# def compute_metrics(df_original, predictions, scores=None, row_mask=None):
#     """Compute classification and false-alarm metrics only when ground truth exists.

#     A supplied label/class/target column is ground truth. Metrics are omitted
#     rather than fabricated for an unlabeled CSV.
#     """
#     label_col = find_label_column(df_original)
#     if label_col is None:
#         return None
#     labels = df_original[label_col]
#     mask = labels.notna().to_numpy()
#     if row_mask is not None:
#         mask &= np.asarray(row_mask, dtype=bool)
#     if not mask.any():
#         return None
#     y_true = _binary_labels(labels.iloc[np.flatnonzero(mask)])
#     y_pred = np.asarray(predictions).astype(int).reshape(-1)[mask]
#     y_score = None
#     if scores is not None:
#         y_score = np.asarray(scores, dtype=float).reshape(-1)[mask]
#         y_score = np.nan_to_num(y_score, nan=0.0, posinf=1.0, neginf=0.0)
#     tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
#     fpr = fp / (fp + tn) if (fp + tn) else 0.0
#     tpr = tp / (tp + fn) if (tp + fn) else 0.0
#     specificity = tn / (tn + fp) if (tn + fp) else 0.0
#     try:
#         roc_auc = float(roc_auc_score(y_true, y_score)) if y_score is not None and len(np.unique(y_true)) == 2 else None
#     except Exception:
#         roc_auc = None
#     try:
#         pr_auc = float(average_precision_score(y_true, y_score)) if y_score is not None and len(np.unique(y_true)) == 2 else None
#     except Exception:
#         pr_auc = None
#     return {
#         "label_column": str(label_col),
#         "labelled_records": int(mask.sum()),
#         "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
#         "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
#         "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
#         "tpr": round(float(tpr), 6),
#         "fpr": round(float(fpr), 6),
#         "specificity": round(float(specificity), 6),
#         "balanced_accuracy": round(float(balanced_accuracy_score(y_true, y_pred)), 6),
#         "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
#         "mcc": round(float(matthews_corrcoef(y_true, y_pred)), 6),
#         "roc_auc": round(roc_auc, 6) if roc_auc is not None else None,
#         "pr_auc": round(pr_auc, 6) if pr_auc is not None else None,
#         "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
#     }


# def make_response(payload, label):
#     """Serialize once with strict JSON so NaN values cannot break the response."""
#     started = time.time()
#     body = json.dumps(_json_safe(payload), allow_nan=False, separators=(",", ":"))
#     print(f"[{label}] response ready: {len(body) / 1e6:.2f} MB; serialization {time.time() - started:.2f}s", flush=True)
#     return Response(content=body, media_type="application/json")


# # -----------------------------------------------------------------------------
# # API endpoints.
# # -----------------------------------------------------------------------------
# @app.get("/")
# def root():
#     return {"service": "AI-SIEM API", "version": "4.0", "docs": "/docs", "health": "/health"}


# @app.get("/health")
# def health():
#     return {"status": "ok", "service": "AI-SIEM API", "version": "4.0"}


# @app.get("/schema/{dataset}")
# def schema(dataset: DatasetEnum):
#     try:
#         artifacts = load_artifacts(dataset.value)
#         return {
#             "dataset": dataset.value,
#             "required_columns": required_columns(artifacts),
#             "optional_columns": ["label", "class", "target"],
#         }
#     except FileNotFoundError:
#         raise HTTPException(status_code=404, detail=f"No saved preprocessing artifacts found for {dataset.value}.")
#     except Exception as exc:
#         raise HTTPException(status_code=500, detail=f"Could not load dataset schema: {exc}")


# @app.post("/inspect")
# def inspect_dataset(dataset: DatasetEnum = Form(...), file: UploadFile = File(...)):
#     """Validate the CSV and return a compact profile plus a small data preview."""
#     try:
#         raw, size_bytes = read_raw_csv(file, MAX_ROWS)
#         artifacts = load_artifacts(dataset.value)
#         label_col = find_label_column(raw)
#         feature_frame = raw.drop(columns=[label_col]) if label_col else raw
#         missing_required = [c for c in required_columns(artifacts) if c not in raw.columns]
#         numeric_cols = feature_frame.select_dtypes(include=[np.number]).columns.tolist()
#         categorical_cols = [c for c in feature_frame.columns if c not in numeric_cols]
#         missing_cells = int(feature_frame.isna().sum().sum())
#         # Treat +/- infinity as invalid numeric values as well.
#         if numeric_cols:
#             missing_cells += int(np.isinf(feature_frame[numeric_cols].to_numpy(dtype=float, copy=True)).sum())
#         preview = raw.head(8).astype(object).where(pd.notna(raw.head(8)), None).to_dict(orient="records")
#         return {
#             "dataset": dataset.value,
#             "filename": file.filename or "uploaded.csv",
#             "size_bytes": int(size_bytes),
#             "total_records": int(len(raw)),
#             "total_columns": int(len(raw.columns)),
#             "feature_columns": int(len(feature_frame.columns)),
#             "numeric_features": int(len(numeric_cols)),
#             "categorical_features": int(len(categorical_cols)),
#             "missing_cells": missing_cells,
#             "duplicate_rows": int(raw.duplicated().sum()),
#             "label_column": str(label_col) if label_col else None,
#             "drift": compare_dataset_profile(dataset.value, feature_frame),
#             "schema_valid": len(missing_required) == 0,
#             "missing_required_columns": missing_required[:30],
#             "preview_columns": [str(c) for c in raw.columns],
#             "preview_rows": preview,
#         }
#     except InputError as exc:
#         raise HTTPException(status_code=422, detail=str(exc))
#     except Exception as exc:
#         raise HTTPException(status_code=500, detail=f"Dataset inspection failed: {exc}")


# @app.post("/predict")
# def predict(
#     dataset: DatasetEnum = Form(...),
#     model_type: ModelEnum = Form(...),
#     file: UploadFile = File(...),
# ):
#     try:
#         with SCAN_LOCK:
#             started = time.time()
#             dataset_name = dataset.value
#             original, features, artifacts = read_and_prepare(file, dataset_name)
#             predictions, scores, similarities, unusual_events, score_kind = scan_in_chunks(
#                 features, artifacts, dataset_name, model_type.value
#             )
#             predicted_labels = ["normal" if int(value) == 0 else "attack" for value in predictions]
#             total_records = len(predicted_labels)
#             threat_count = int(predictions.sum())
#             normal_count = total_records - threat_count
#             original_with_predictions = original.copy()
#             original_with_predictions["predicted_status"] = predicted_labels

#             threat_indices = np.flatnonzero(predictions == 1)
#             keep = threat_indices
#             if MAX_THREAT_ROWS and len(threat_indices) > MAX_THREAT_ROWS:
#                 selected = np.argsort(-scores[threat_indices])[:MAX_THREAT_ROWS]
#                 keep = np.sort(threat_indices[selected])

#             threat_frame = original_with_predictions.iloc[keep].astype(object)
#             threat_frame = threat_frame.where(pd.notna(threat_frame), None)
#             threat_records = threat_frame.to_dict(orient="records")
#             correlations = build_alert_correlations(original, threat_indices)
#             threat_meta = build_threat_meta(keep, scores, similarities, unusual_events, correlations)
#             elapsed = round(time.time() - started, 3)
#             metrics = compute_metrics(original_with_predictions, predictions, scores)
#             drift = compare_dataset_profile(dataset_name, features)
#             summary = {
#                 "total_records": int(total_records),
#                 "normal_traffic": int(normal_count),
#                 "detected_threats": int(threat_count),
#                 "threat_rate": round(100.0 * threat_count / total_records, 3) if total_records else 0.0,
#                 "severity_counts": severity_counts(scores[threat_indices]),
#                 "threats_returned": int(len(threat_records)),
#                 "threats_truncated": len(threat_records) < threat_count,
#                 "dataset": dataset_name,
#                 "model_type": model_type.value,
#                 "elapsed_seconds": elapsed,
#                 "score_kind": score_kind,
#                 "score_note": "Displayed model scores are not guaranteed to be calibrated probabilities.",
#                 "chunk_rows": int(CHUNK_ROWS),
#                 "chunks_processed": int(math.ceil(total_records / CHUNK_ROWS)),
#                 "drift": drift,
#             }
#             scan_id, alert_ids = save_scan_and_alerts(
#                 dataset_name, model_type.value, file.filename or "uploaded.csv",
#                 summary, metrics, threat_records, threat_meta,
#             )
#             for item, alert_id in zip(threat_meta, alert_ids):
#                 item["alert_id"] = alert_id
#                 item["status"] = "new"
#             # Save this successful batch as the comparison baseline for the next upload.
#             save_dataset_profile(dataset_name, features)

#             payload = {
#                 "scan_id": scan_id,
#                 "summary": summary,
#                 "threat_details": threat_records,
#                 "threat_meta": threat_meta,
#                 "metrics": metrics,
#                 # These arrays let the browser append predictions to the original CSV
#                 # without sending all benign rows back in full JSON objects.
#                 "all_predictions": predicted_labels,
#                 "all_scores": np.round(scores.astype(float), 6).tolist(),
#             }
#             return make_response(payload, "predict")
#     except InputError as exc:
#         raise HTTPException(status_code=422, detail=str(exc))
#     except HTTPException:
#         raise
#     except Exception as exc:
#         print(f"[predict] failed: {type(exc).__name__}: {exc}", flush=True)
#         raise HTTPException(status_code=500, detail=f"Prediction failed: {exc}")


# @app.post("/compare")
# def compare(dataset: DatasetEnum = Form(...), file: UploadFile = File(...)):
#     """Run each configured model on the same prepared feature matrix and compare.

#     Ties in the consensus vote are marked as 'review' rather than silently
#     presenting an arbitrary normal/attack decision.
#     """
#     try:
#         with SCAN_LOCK:
#             dataset_name = dataset.value
#             original, features, artifacts = read_and_prepare(file, dataset_name, COMPARE_MAX_ROWS)
#             batches = [
#                 preprocess(features.iloc[start:start + CHUNK_ROWS], artifacts)[0]
#                 for start in range(0, len(features), CHUNK_ROWS)
#             ]
#             X_scaled = np.vstack(batches)
#             total = len(original)
#             rows = []
#             predictions_by_model = {}
#             for model in ModelEnum:
#                 model_started = time.time()
#                 try:
#                     model_predictions, model_scores, score_kind = run_model(
#                         dataset_name, model.value, X_scaled, artifacts["meta"], want_scores=True
#                     )
#                     model_predictions = np.asarray(model_predictions).astype(int).reshape(-1)
#                     model_scores = np.asarray(model_scores, dtype=float).reshape(-1)
#                     predictions_by_model[model.value] = model_predictions
#                     threats = int(model_predictions.sum())
#                     metrics = compute_metrics(original, model_predictions, model_scores)
#                     row = {
#                         "model": model.value,
#                         "status": "ok",
#                         "threats": threats,
#                         "normal": total - threats,
#                         "threat_rate": round(100.0 * threats / total, 3) if total else 0.0,
#                         "seconds": round(time.time() - model_started, 3),
#                         "score_kind": score_kind,
#                     }
#                     if metrics:
#                         row["metrics"] = metrics
#                     rows.append(row)
#                 except Exception as exc:
#                     rows.append({"model": model.value, "status": "error", "detail": str(exc)})

#             successful_count = len(predictions_by_model)
#             consensus = None
#             agreement = None
#             review_records = []
#             if successful_count >= 2:
#                 stacked = np.vstack(list(predictions_by_model.values()))
#                 attack_votes = stacked.sum(axis=0)
#                 normal_votes = successful_count - attack_votes
#                 ties = attack_votes == normal_votes
#                 # Majority labels are returned for all rows; ties are separately marked for review.
#                 majority_predictions = (attack_votes > normal_votes).astype(int)
#                 agreement_per_row = np.maximum(attack_votes, normal_votes) / successful_count
#                 decisive_mask = ~ties
#                 consensus_scores = attack_votes / successful_count
#                 consensus_metrics = compute_metrics(
#                     original, majority_predictions, consensus_scores, row_mask=decisive_mask
#                 )
#                 review_indices = np.flatnonzero((attack_votes > 0) & (normal_votes > 0))
#                 # Show the closest votes first: those are the least certain agreements.
#                 review_indices = sorted(
#                     review_indices,
#                     key=lambda i: abs(int(attack_votes[i]) - int(normal_votes[i]))
#                 )[:MAX_CONSENSUS_PREVIEW]
#                 for index in review_indices:
#                     decision = "attack" if attack_votes[index] > normal_votes[index] else (
#                         "normal" if normal_votes[index] > attack_votes[index] else "review"
#                     )
#                     review_records.append({
#                         "row": int(index) + 1,
#                         "attack_votes": int(attack_votes[index]),
#                         "normal_votes": int(normal_votes[index]),
#                         "models_compared": int(successful_count),
#                         "agreement_pct": round(float(agreement_per_row[index] * 100), 2),
#                         "decision": decision,
#                         "requires_review": True,
#                     })
#                 agreement = {
#                     "models_compared": int(successful_count),
#                     "unanimous_threat": int((attack_votes == successful_count).sum()),
#                     "unanimous_normal": int((normal_votes == successful_count).sum()),
#                     "split": int(((attack_votes > 0) & (normal_votes > 0)).sum()),
#                     "average_majority_agreement_pct": round(float(agreement_per_row.mean() * 100), 2),
#                 }
#                 for row in rows:
#                     if row.get("status") == "ok":
#                         same = predictions_by_model[row["model"]][decisive_mask] == majority_predictions[decisive_mask]
#                         row["agrees_with_majority"] = round(100.0 * float(same.mean()), 2) if len(same) else None
#                 consensus = {
#                     "models_compared": int(successful_count),
#                     "total_records": int(total),
#                     "threats": int((majority_predictions == 1).sum()),
#                     "normal": int(((majority_predictions == 0) & decisive_mask).sum()),
#                     "tie_records": int(ties.sum()),
#                     "records_requiring_review": int(((attack_votes > 0) & (normal_votes > 0)).sum()),
#                     "average_majority_agreement_pct": agreement["average_majority_agreement_pct"],
#                     "tie_policy": "Ties are marked for manual review; metrics exclude tied rows.",
#                     "metrics_excluding_ties": consensus_metrics,
#                 }
#             payload = {
#                 "dataset": dataset_name,
#                 "file": file.filename or "uploaded.csv",
#                 "total_records": int(total),
#                 "models": rows,
#                 "agreement": agreement,
#                 "consensus": consensus,
#                 "review_records": review_records,
#             }
#             return make_response(payload, "compare")
#     except InputError as exc:
#         raise HTTPException(status_code=422, detail=str(exc))
#     except HTTPException:
#         raise
#     except Exception as exc:
#         print(f"[compare] failed: {type(exc).__name__}: {exc}", flush=True)
#         raise HTTPException(status_code=500, detail=f"Model comparison failed: {exc}")


# @app.get("/history")
# def get_history(limit: int = Query(30, ge=1, le=200)):
#     with database() as conn:
#         rows = conn.execute(
#             "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
#         ).fetchall()
#     items = []
#     for row in rows:
#         metrics = json.loads(row["metrics_json"]) if row["metrics_json"] else None
#         items.append({
#             "id": int(row["id"]),
#             "created_at": row["created_at"],
#             "dataset": row["dataset"],
#             "model": row["model"],
#             "filename": row["filename"],
#             "total_records": int(row["total_records"]),
#             "normal_traffic": int(row["normal_traffic"]),
#             "detected_threats": int(row["detected_threats"]),
#             "elapsed_seconds": float(row["elapsed_seconds"]),
#             "metrics": metrics,
#         })
#     return {"items": items, "count": len(items)}


# @app.delete("/history")
# def clear_history():
#     with database() as conn:
#         conn.execute("DELETE FROM scans")
#     return {"status": "cleared"}


# @app.get("/alerts")
# def get_alerts(
#     status: Optional[str] = Query(None),
#     severity: Optional[str] = Query(None),
#     q: Optional[str] = Query(None, max_length=120),
#     limit: int = Query(100, ge=1, le=500),
#     offset: int = Query(0, ge=0),
# ):
#     clauses = []
#     params = []
#     if status and status.lower() != "all":
#         if status.lower() not in {"new", "reviewed", "resolved"}:
#             raise HTTPException(status_code=422, detail="status must be new, reviewed or resolved")
#         clauses.append("a.status = ?")
#         params.append(status.lower())
#     if severity and severity.lower() != "all":
#         if severity.lower() not in {"low", "medium", "high"}:
#             raise HTTPException(status_code=422, detail="severity must be low, medium or high")
#         clauses.append("a.severity = ?")
#         params.append(severity.lower())
#     if q:
#         clauses.append("(a.source_ip LIKE ? OR a.destination_ip LIKE ? OR CAST(a.row_number AS TEXT) LIKE ? OR a.record_json LIKE ?)")
#         pattern = f"%{q}%"
#         params.extend([pattern, pattern, pattern, pattern])
#     where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
#     with database() as conn:
#         total = conn.execute("SELECT COUNT(*) FROM alerts a" + where, params).fetchone()[0]
#         rows = conn.execute(
#             """SELECT a.*, s.dataset, s.model, s.filename
#                FROM alerts a JOIN scans s ON s.id=a.scan_id""" + where +
#             " ORDER BY a.id DESC LIMIT ? OFFSET ?",
#             params + [limit, offset],
#         ).fetchall()
#     items = []
#     for row in rows:
#         items.append({
#             "id": int(row["id"]),
#             "scan_id": int(row["scan_id"]),
#             "created_at": row["created_at"],
#             "row_number": int(row["row_number"]),
#             "severity": row["severity"],
#             "model_score": float(row["model_score"]),
#             "similarity_to_normal": row["similarity_to_normal"],
#             "source_ip": row["source_ip"],
#             "destination_ip": row["destination_ip"],
#             "status": row["status"],
#             "dataset": row["dataset"],
#             "model": row["model"],
#             "filename": row["filename"],
#             "record": json.loads(row["record_json"]),
#             "meta": json.loads(row["meta_json"]),
#         })
#     return {"items": items, "total": int(total), "limit": limit, "offset": offset}


# @app.patch("/alerts/{alert_id}")
# def update_alert(alert_id: int, payload: dict = Body(...)):
#     new_status = str(payload.get("status", "")).strip().lower()
#     if new_status not in {"new", "reviewed", "resolved"}:
#         raise HTTPException(status_code=422, detail="status must be new, reviewed or resolved")
#     with database() as conn:
#         cursor = conn.execute("UPDATE alerts SET status=? WHERE id=?", (new_status, alert_id))
#         if cursor.rowcount == 0:
#             raise HTTPException(status_code=404, detail="Alert not found")
#         row = conn.execute("SELECT id,status FROM alerts WHERE id=?", (alert_id,)).fetchone()
#     return {"id": int(row["id"]), "status": row["status"]}


# # Operational endpoint: this confirms the API is up and lists supported combinations.
# # It does not claim all large model files are already loaded into RAM.
# @app.get("/capabilities")
# def capabilities():
#     return {
#         "datasets": [item.value for item in DatasetEnum],
#         "models": [item.value for item in ModelEnum],
#         "max_upload_mb": MAX_UPLOAD_MB,
#         "max_rows": MAX_ROWS,
#         "compare_max_rows": COMPARE_MAX_ROWS,
#         "model_loading": "lazy",
#         "database_path_configured": True,
#     }



# ####UpdatedV3 glitchhy
# """AI-SIEM backend (FastAPI).

# This version keeps the preprocessing contract used to train the supplied model
# artifacts. Do not replace its encoder/vectorizer/basepoint/scaler pipeline unless
# you retrain every model with the new input representation.
# """

# import os
# os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
# os.environ.setdefault("TF_ENABLE_ONEDNN_OPTS", "0")

# import csv
# import io
# import json
# import math
# import pickle
# import re
# import shutil
# import sqlite3
# import threading
# import time
# from datetime import datetime, timezone
# from contextlib import contextmanager
# from enum import Enum
# from functools import lru_cache
# from typing import Optional

# import joblib
# import numpy as np
# import pandas as pd
# from fastapi import Body, FastAPI, File, Form, HTTPException, Query, UploadFile
# from fastapi.middleware.cors import CORSMiddleware
# from fastapi.responses import Response
# from huggingface_hub import hf_hub_download
# from sklearn.metrics import (
#     accuracy_score,
#     average_precision_score,
#     balanced_accuracy_score,
#     confusion_matrix,
#     f1_score,
#     matthews_corrcoef,
#     precision_score,
#     recall_score,
#     roc_auc_score,
# )
# from sklearn.metrics.pairwise import cosine_similarity

# # -----------------------------------------------------------------------------
# # Configuration. Set these as environment variables on your host when needed.
# # -----------------------------------------------------------------------------
# BASE_DIR = os.getenv("MODEL_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "saved_models")
# HF_REPO = os.getenv("HF_REPO", "Rithvik-3103/cyber-ann-models")
# HF_TOKEN = os.getenv("HF_TOKEN") or None
# MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "30"))
# MAX_THREAT_ROWS = int(os.getenv("MAX_THREAT_ROWS", "2000"))
# MAX_ROWS = int(os.getenv("MAX_ROWS", "100000"))
# COMPARE_MAX_ROWS = int(os.getenv("COMPARE_MAX_ROWS", "30000"))
# CHUNK_ROWS = int(os.getenv("CHUNK_ROWS", "20000"))
# MAX_CONSENSUS_PREVIEW = int(os.getenv("MAX_CONSENSUS_PREVIEW", "250"))
# SEVERITY_BANDS = ((0.90, "high"), (0.70, "medium"))
# DB_PATH = os.getenv("DATABASE_PATH") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "ai_siem.db")

# os.makedirs(BASE_DIR, exist_ok=True)
# os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)

# # Keep one heavy scan at a time to avoid exhausting RAM on a small deployment.
# SCAN_LOCK = threading.Lock()


# # -----------------------------------------------------------------------------
# # Database: stores scan summaries and alert workflow status across page refreshes.
# # -----------------------------------------------------------------------------
# def db_connect():
#     conn = sqlite3.connect(DB_PATH, timeout=30)
#     conn.row_factory = sqlite3.Row
#     conn.execute("PRAGMA foreign_keys = ON")
#     return conn


# @contextmanager
# def database():
#     """Commit/rollback and always close each short-lived SQLite connection."""
#     conn = db_connect()
#     try:
#         yield conn
#         conn.commit()
#     except Exception:
#         conn.rollback()
#         raise
#     finally:
#         conn.close()


# def init_database():
#     with database() as conn:
#         conn.execute(
#             """CREATE TABLE IF NOT EXISTS scans (
#                 id INTEGER PRIMARY KEY AUTOINCREMENT,
#                 created_at TEXT NOT NULL,
#                 dataset TEXT NOT NULL,
#                 model TEXT NOT NULL,
#                 filename TEXT NOT NULL,
#                 total_records INTEGER NOT NULL,
#                 normal_traffic INTEGER NOT NULL,
#                 detected_threats INTEGER NOT NULL,
#                 elapsed_seconds REAL NOT NULL,
#                 metrics_json TEXT
#             )"""
#         )
#         conn.execute(
#             """CREATE TABLE IF NOT EXISTS alerts (
#                 id INTEGER PRIMARY KEY AUTOINCREMENT,
#                 scan_id INTEGER NOT NULL,
#                 created_at TEXT NOT NULL,
#                 row_number INTEGER NOT NULL,
#                 severity TEXT NOT NULL,
#                 model_score REAL NOT NULL,
#                 similarity_to_normal REAL,
#                 source_ip TEXT,
#                 destination_ip TEXT,
#                 status TEXT NOT NULL DEFAULT 'new',
#                 record_json TEXT NOT NULL,
#                 meta_json TEXT NOT NULL,
#                 FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
#             )"""
#         )
#         conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_scan ON alerts(scan_id)")
#         conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)")
#         conn.execute(
#             """CREATE TABLE IF NOT EXISTS dataset_profiles (
#                 dataset TEXT PRIMARY KEY,
#                 updated_at TEXT NOT NULL,
#                 profile_json TEXT NOT NULL
#             )"""
#         )


# init_database()


# def _json_safe(value):
#     """Convert numpy/pandas values to strict JSON-safe Python values."""
#     if value is None:
#         return None
#     if isinstance(value, dict):
#         return {str(k): _json_safe(v) for k, v in value.items()}
#     if isinstance(value, (list, tuple)):
#         return [_json_safe(v) for v in value]
#     if isinstance(value, (np.integer,)):
#         return int(value)
#     if isinstance(value, (np.floating, float)):
#         x = float(value)
#         return x if math.isfinite(x) else None
#     if isinstance(value, (np.bool_, bool)):
#         return bool(value)
#     if pd.isna(value):
#         return None
#     if isinstance(value, (pd.Timestamp, datetime)):
#         return value.isoformat()
#     return value


# def save_scan_and_alerts(dataset, model, filename, summary, metrics, records, metadata):
#     """Persist a completed prediction scan and the alert rows returned to UI."""
#     created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
#     with database() as conn:
#         cur = conn.execute(
#             """INSERT INTO scans
#                (created_at,dataset,model,filename,total_records,normal_traffic,
#                 detected_threats,elapsed_seconds,metrics_json)
#                VALUES (?,?,?,?,?,?,?,?,?)""",
#             (
#                 created_at, dataset, model, filename,
#                 int(summary["total_records"]), int(summary["normal_traffic"]),
#                 int(summary["detected_threats"]), float(summary["elapsed_seconds"]),
#                 json.dumps(_json_safe(metrics), separators=(",", ":")) if metrics else None,
#             ),
#         )
#         scan_id = int(cur.lastrowid)
#         alert_ids = []
#         for record, meta in zip(records, metadata):
#             src = meta.get("source_ip")
#             dst = meta.get("destination_ip")
#             cur = conn.execute(
#                 """INSERT INTO alerts
#                    (scan_id,created_at,row_number,severity,model_score,similarity_to_normal,
#                     source_ip,destination_ip,status,record_json,meta_json)
#                    VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
#                 (
#                     scan_id, created_at, int(meta["row"]), str(meta["severity"]),
#                     float(meta.get("score", 0.0)), float(meta.get("similarity_to_normal", 0.0)),
#                     str(src) if src is not None else None,
#                     str(dst) if dst is not None else None,
#                     "new",
#                     json.dumps(_json_safe(record), separators=(",", ":")),
#                     json.dumps(_json_safe(meta), separators=(",", ":")),
#                 ),
#             )
#             alert_ids.append(int(cur.lastrowid))
#     return scan_id, alert_ids


# # -----------------------------------------------------------------------------
# # FastAPI app and cross-origin settings.
# # -----------------------------------------------------------------------------
# app = FastAPI(title="AI-SIEM Multi-Dataset Intrusion Detection API", version="4.0.0")
# raw_origins = os.getenv("ALLOWED_ORIGINS", "*")
# origins = [origin.strip().rstrip("/") for origin in raw_origins.split(",") if origin.strip()]
# if not origins:
#     origins = ["*"]
# app.add_middleware(
#     CORSMiddleware,
#     allow_origins=origins,
#     allow_credentials=False,
#     allow_methods=["*"],
#     allow_headers=["*"],
# )


# class DatasetEnum(str, Enum):
#     nsl_kdd = "nsl_kdd"
#     cicids2017 = "cicids2017"
#     unsw_nb15 = "unsw_nb15"


# class ModelEnum(str, Enum):
#     svm = "svm"
#     knn = "knn"
#     random_forest = "random_forest"
#     naive_bayes = "naive_bayes"
#     decision_tree = "decision_tree"
#     fcnn = "fcnn"
#     cnn = "cnn"
#     lstm = "lstm"


# # -----------------------------------------------------------------------------
# # Model artifact loading. Artifacts are downloaded lazily from Hugging Face.
# # -----------------------------------------------------------------------------
# def ensure_file(filename):
#     path = os.path.join(BASE_DIR, filename)
#     if os.path.isfile(path):
#         return path
#     print(f"[HF] Downloading {filename} from {HF_REPO}", flush=True)
#     try:
#         downloaded_path = hf_hub_download(
#             repo_id=HF_REPO,
#             repo_type="model",
#             filename=filename,
#             token=HF_TOKEN,
#         )
#         shutil.copy2(downloaded_path, path)
#         print(f"[HF] Download successful: {filename}", flush=True)
#         return path
#     except Exception as exc:
#         print(f"[HF] Download failed: {filename}: {type(exc).__name__}: {exc}", flush=True)
#         raise


# def sanitize(name):
#     return re.sub(r"[^0-9a-zA-Z]+", "_", str(name).strip()).strip("_").lower()


# class EventEncoder:
#     """Restores the fitted feature-to-event-token encoder saved during training."""
#     def __init__(self, n_bins=10):
#         self.n_bins = n_bins
#         self.num_cols, self.cat_cols, self.edges = [], [], {}

#     def transform(self, df):
#         cols = []
#         for col in self.num_cols:
#             edges = self.edges[col]
#             values = df[col].to_numpy(dtype=np.float64)
#             indices = np.searchsorted(edges, values, side="left")
#             lookup = np.array([f"{sanitize(col)}_b{i}" for i in range(len(edges) + 1)], dtype=object)
#             cols.append(lookup[indices])
#         for col in self.cat_cols:
#             values = (
#                 df[col].astype(str).str.strip().str.lower()
#                 .str.replace(r"\s+", "_", regex=True)
#             )
#             cols.append((sanitize(col) + "_" + values).to_numpy(dtype=object))
#         if not cols:
#             raise ValueError("The saved event encoder has no configured input columns.")
#         matrix = np.column_stack(cols)
#         return [" ".join(row) for row in matrix]

#     def load_state(self, state_dict):
#         self.n_bins = state_dict["n_bins"]
#         self.num_cols = state_dict["num_cols"]
#         self.cat_cols = state_dict["cat_cols"]
#         self.edges = state_dict["edges"]
#         return self


# def clean_dataframe(df):
#     """Clean missing and infinite feature values without modifying the fitted schema."""
#     cleaned = df.replace([np.inf, -np.inf], np.nan).copy()
#     for col in cleaned.select_dtypes(include=[np.number]).columns:
#         if cleaned[col].isna().any():
#             median = cleaned[col].median()
#             cleaned[col] = cleaned[col].fillna(0 if pd.isna(median) else median)
#     for col in [c for c in cleaned.columns if not pd.api.types.is_numeric_dtype(cleaned[c])]:
#         if cleaned[col].isna().any():
#             mode = cleaned[col].mode()
#             cleaned[col] = cleaned[col].fillna(mode.iloc[0] if not mode.empty else "unknown")
#     return cleaned


# def to_sequence(X, steps=32):
#     """Reshape a feature vector to the tensor shape expected by the saved LSTM.

#     NOTE: this is the same feature reshape used by the supplied model pipeline;
#     it is not a chronological sequence of multiple CSV records.
#     """
#     n_rows, n_features = X.shape
#     padding = (-n_features) % steps
#     if padding:
#         X = np.hstack([X, np.zeros((n_rows, padding), dtype=X.dtype)])
#     return X.reshape(n_rows, steps, -1)


# @lru_cache(maxsize=3)
# def load_artifacts(prefix):
#     def load_pickle(suffix):
#         with open(ensure_file(f"{prefix}_{suffix}.pkl"), "rb") as handle:
#             return pickle.load(handle)

#     encoder = EventEncoder().load_state(load_pickle("event_encoder"))
#     vectorizer = load_pickle("vectorizer")
#     basepoint = load_pickle("basepoint")
#     scaler = load_pickle("scaler")
#     meta = load_pickle("meta")
#     try:
#         feature_names = np.asarray(vectorizer.get_feature_names_out())
#     except Exception:
#         feature_names = None
#     basepoint_dense = basepoint.toarray() if hasattr(basepoint, "toarray") else basepoint
#     basepoint_vector = np.asarray(basepoint_dense, dtype=np.float64).reshape(-1)
#     return {
#         "enc": encoder,
#         "vec": vectorizer,
#         "basepoint": basepoint,
#         "scaler": scaler,
#         "meta": meta,
#         "feature_names": feature_names,
#         "bp_vec": basepoint_vector,
#     }


# @lru_cache(maxsize=3)
# def load_dl_model(filename):
#     # TensorFlow is imported only when a neural network is first requested.
#     import tensorflow as tf
#     return tf.keras.models.load_model(ensure_file(filename), compile=False)


# @lru_cache(maxsize=8)
# def load_ml_model(filename):
#     return joblib.load(ensure_file(filename))


# def preprocess(df, artifacts):
#     """Paper-inspired row profile: event tokens -> TF-IDF -> basepoint similarity.

#     Keep this sequence identical to training-time preprocessing so existing
#     .keras and .pkl model files receive the feature shape they expect.
#     """
#     event_documents = artifacts["enc"].transform(df)
#     event_vectors = artifacts["vec"].transform(event_documents)
#     similarities = cosine_similarity(event_vectors, artifacts["basepoint"]).astype(np.float32)
#     dense_vectors = event_vectors.toarray()
#     profile_features = np.hstack([dense_vectors, similarities])
#     scaled = artifacts["scaler"].transform(profile_features).astype(np.float32)
#     clip_value = float(artifacts["meta"].get("clip", 10.0))
#     np.clip(scaled, -clip_value, clip_value, out=scaled)
#     return scaled, dense_vectors, similarities.max(axis=1)


# class InputError(ValueError):
#     pass


# def required_columns(artifacts):
#     return [str(c) for c in (*artifacts["enc"].num_cols, *artifacts["enc"].cat_cols)]


# def check_required_columns(df, artifacts, dataset_name):
#     required = required_columns(artifacts)
#     present = {str(c) for c in df.columns}
#     missing = [col for col in required if col not in present]
#     if missing:
#         shown = ", ".join(repr(col) for col in missing[:10])
#         more = f" (and {len(missing) - 10} more)" if len(missing) > 10 else ""
#         raise InputError(
#             f"Your CSV is missing {len(missing)} of the {len(required)} columns the {dataset_name} "
#             f"model needs: {shown}{more}. Check the dataset selection and CSV file."
#         )


# LABEL_NAMES = {"label", "class", "target", "attack_label", "is_attack", "isattack"}
# NORMAL_LABELS = {
#     "normal", "benign", "0", "0.0", "false", "none", "legitimate", "clean", "no attack", "no_attack", "non attack", "nonattack", "non-attack", "non_attack"
# }


# def find_label_column(df):
#     for col in df.columns:
#         normalized = re.sub(r"[^a-z0-9]+", "_", str(col).strip().lower()).strip("_")
#         if normalized in LABEL_NAMES:
#             return col
#     return None


# def read_raw_csv(upload, max_rows):
#     # Enforce the upload limit on the server, not only in the browser.
#     upload.file.seek(0, os.SEEK_END)
#     size = upload.file.tell()
#     upload.file.seek(0)
#     if size > MAX_UPLOAD_MB * 1024 * 1024:
#         raise InputError(f"File is {size / 1024 / 1024:.1f} MB. Server limit: {MAX_UPLOAD_MB} MB.")
#     try:
#         raw = pd.read_csv(upload.file, nrows=max_rows + 1, low_memory=False)
#     except Exception as exc:
#         raise InputError(f"Could not read the uploaded file as CSV: {exc}")
#     if raw.empty:
#         raise InputError("The uploaded CSV has no data rows.")
#     if len(raw) > max_rows:
#         raise InputError(f"CSV exceeds the {max_rows:,}-row limit. Upload a smaller sample or split the file.")
#     raw.columns = [str(c).strip() for c in raw.columns]
#     return raw, size


# def read_and_prepare(upload, dataset_name, max_rows=None):
#     raw, _ = read_raw_csv(upload, max_rows or MAX_ROWS)
#     label_col = find_label_column(raw)
#     labels = raw[label_col].copy() if label_col is not None else None
#     features = raw.drop(columns=[label_col]) if label_col is not None else raw.copy()
#     cleaned = clean_dataframe(features)
#     artifacts = load_artifacts(dataset_name)
#     check_required_columns(cleaned, artifacts, dataset_name)
#     original = cleaned.copy()
#     if labels is not None:
#         original[label_col] = labels.to_numpy()
#     return original, cleaned, artifacts


# # -----------------------------------------------------------------------------
# # Dataset drift screening. Compares this upload with the last successfully
# # scanned batch for the same dataset. It is a heuristic warning, not an IDS rule.
# # -----------------------------------------------------------------------------
# def numeric_profile(df):
#     result = {}
#     for column in df.select_dtypes(include=[np.number]).columns:
#         values = pd.to_numeric(df[column], errors="coerce").replace([np.inf, -np.inf], np.nan).dropna()
#         if values.empty:
#             continue
#         result[str(column)] = {
#             "mean": float(values.mean()),
#             "std": float(values.std(ddof=0)),
#             "median": float(values.median()),
#             "p10": float(values.quantile(0.10)),
#             "p90": float(values.quantile(0.90)),
#             "count": int(values.size),
#         }
#     return result


# def compare_dataset_profile(dataset_name, df):
#     current = numeric_profile(df)
#     with database() as conn:
#         row = conn.execute("SELECT updated_at,profile_json FROM dataset_profiles WHERE dataset=?", (dataset_name,)).fetchone()
#     if row is None:
#         return {"has_baseline": False, "features_checked": 0, "changed_features": [], "message": "No previous successful scan is available as a baseline."}
#     baseline = json.loads(row["profile_json"])
#     changed = []
#     checked = 0
#     for column, stats in current.items():
#         old = baseline.get(column)
#         if not old:
#             continue
#         checked += 1
#         old_std = float(old.get("std", 0.0))
#         scale = old_std if old_std > 1e-9 else max(abs(float(old.get("mean", 0.0))), 1.0)
#         mean_shift = abs(float(stats["mean"]) - float(old.get("mean", 0.0))) / scale
#         if mean_shift >= 1.0:
#             changed.append({"feature": column, "mean_shift_in_baseline_std": round(mean_shift, 3)})
#     changed.sort(key=lambda item: item["mean_shift_in_baseline_std"], reverse=True)
#     return {
#         "has_baseline": True,
#         "baseline_updated_at": row["updated_at"],
#         "features_checked": checked,
#         "changed_features": changed[:15],
#         "changed_feature_count": len(changed),
#         "changed_feature_rate": round(100.0 * len(changed) / checked, 2) if checked else 0.0,
#         "threshold": "absolute mean shift >= 1 baseline standard deviation (heuristic)",
#         "message": "Potential feature-distribution shift detected." if changed else "No large mean shift detected by this screening check.",
#     }


# def save_dataset_profile(dataset_name, df):
#     profile = numeric_profile(df)
#     updated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
#     with database() as conn:
#         conn.execute(
#             """INSERT INTO dataset_profiles(dataset,updated_at,profile_json) VALUES(?,?,?)
#                ON CONFLICT(dataset) DO UPDATE SET updated_at=excluded.updated_at,profile_json=excluded.profile_json""",
#             (dataset_name, updated_at, json.dumps(profile, separators=(",", ":"))),
#         )


# # -----------------------------------------------------------------------------
# # Prediction functions. The original model-specific inference behaviour is kept.
# # -----------------------------------------------------------------------------
# def predict_fcnn(model, X_scaled, dataset_name):
#     probabilities = np.asarray(model.predict(X_scaled, batch_size=1024, verbose=0)).reshape(-1)
#     if dataset_name == "cicids2017":
#         # Preserve the CICIDS2017 threshold that was used by the supplied build.
#         scores = np.power(probabilities, 0.65)
#         predictions = (scores >= 0.01).astype(int)
#     else:
#         scores = probabilities
#         predictions = (probabilities >= 0.5).astype(int)
#     return predictions, scores


# def predict_cnn_lstm(model, X_scaled, model_type, meta):
#     if model_type == "cnn":
#         model_input = X_scaled[..., np.newaxis]
#     elif model_type == "lstm":
#         model_input = to_sequence(X_scaled, steps=int(meta.get("lstm_steps", 32)))
#     else:
#         model_input = X_scaled
#     scores = np.asarray(model.predict(model_input, batch_size=1024, verbose=0)).reshape(-1)
#     return (scores >= 0.5).astype(int), scores


# def predict_ml_model(model, X_scaled, want_scores=True):
#     predictions = np.asarray(model.predict(X_scaled)).astype(int).reshape(-1)
#     scores = None
#     score_kind = "class_output"
#     if want_scores and hasattr(model, "predict_proba"):
#         try:
#             probabilities = np.asarray(model.predict_proba(X_scaled))
#             classes = list(getattr(model, "classes_", [0, 1]))
#             column = classes.index(1) if 1 in classes else probabilities.shape[1] - 1
#             scores = probabilities[:, column]
#             score_kind = "probability_output"
#         except Exception:
#             scores = None
#     if want_scores and scores is None and hasattr(model, "decision_function"):
#         try:
#             decision = np.asarray(model.decision_function(X_scaled)).reshape(-1)
#             scores = 1.0 / (1.0 + np.exp(-np.clip(decision, -30, 30)))
#             score_kind = "transformed_decision_score"
#         except Exception:
#             scores = None
#     if scores is None:
#         scores = predictions.astype(float)
#     return predictions, np.asarray(scores, dtype=float).reshape(-1), score_kind


# def run_model(dataset_name, model_name, X_scaled, meta, want_scores=True):
#     if model_name == "fcnn":
#         model = load_dl_model(f"{dataset_name}_dl_fcnn.keras")
#         predictions, scores = predict_fcnn(model, X_scaled, dataset_name)
#         return predictions, scores, "model_output"
#     if model_name in ("cnn", "lstm"):
#         model = load_dl_model(f"{dataset_name}_dl_{model_name}.keras")
#         predictions, scores = predict_cnn_lstm(model, X_scaled, model_name, meta)
#         return predictions, scores, "model_output"
#     model = load_ml_model(f"{dataset_name}_ml_{model_name}.pkl")
#     return predict_ml_model(model, X_scaled, want_scores)


# def top_events(dense_rows, artifacts, top_k=3):
#     """Return largest positive differences from the stored reference profile."""
#     names = artifacts["feature_names"]
#     basepoint = artifacts["bp_vec"]
#     if names is None or basepoint.shape[0] != dense_rows.shape[1]:
#         return [[] for _ in range(len(dense_rows))]
#     delta = dense_rows - basepoint
#     indices = np.argsort(-delta, axis=1)[:, :top_k]
#     return [
#         [str(names[col]) for col in cols if delta[row, col] > 0]
#         for row, cols in enumerate(indices)
#     ]


# def scan_in_chunks(df, artifacts, dataset_name, model_name):
#     """Process input in batches to reduce peak memory use."""
#     row_count = len(df)
#     predictions = np.zeros(row_count, dtype=int)
#     scores = np.zeros(row_count, dtype=np.float64)
#     similarities = np.zeros(row_count, dtype=np.float32)
#     unusual_events = {}
#     score_kind = "model_output"
#     for start in range(0, row_count, CHUNK_ROWS):
#         end = min(row_count, start + CHUNK_ROWS)
#         X_scaled, X_dense, similarity = preprocess(df.iloc[start:end], artifacts)
#         p, s, score_kind = run_model(dataset_name, model_name, X_scaled, artifacts["meta"])
#         p = np.asarray(p).astype(int).reshape(-1)
#         s = np.nan_to_num(np.asarray(s, dtype=np.float64).reshape(-1), nan=0.0, posinf=1.0, neginf=0.0)
#         if len(p) != end - start or len(s) != end - start:
#             raise ValueError(f"{model_name} returned an unexpected prediction count for this batch.")
#         predictions[start:end] = p
#         scores[start:end] = s
#         similarities[start:end] = similarity
#         threat_offsets = np.flatnonzero(p == 1)
#         if len(threat_offsets):
#             for offset, event_names in zip(threat_offsets, top_events(X_dense[threat_offsets], artifacts)):
#                 unusual_events[start + int(offset)] = event_names
#         print(f"[{dataset_name}/{model_name}] processed {end:,}/{row_count:,} rows", flush=True)
#     return predictions, scores, similarities, unusual_events, score_kind


# def severity_of(score):
#     for threshold, label in SEVERITY_BANDS:
#         if score >= threshold:
#             return label
#     return "low"


# def severity_counts(scores):
#     counts = {"high": 0, "medium": 0, "low": 0}
#     remaining = np.ones(len(scores), dtype=bool)
#     for threshold, label in SEVERITY_BANDS:
#         selected = remaining & (scores >= threshold)
#         counts[label] = int(selected.sum())
#         remaining &= ~selected
#     counts["low"] = int(remaining.sum())
#     return counts


# def find_feature_column(df, candidates):
#     lookup = {re.sub(r"[^a-z0-9]+", "", str(col).lower()): col for col in df.columns}
#     for candidate in candidates:
#         key = re.sub(r"[^a-z0-9]+", "", candidate.lower())
#         if key in lookup:
#             return lookup[key]
#     return None


# def build_alert_correlations(df, threat_indices):
#     """Correlate threat rows sharing source/destination information.

#     This is a post-detection SIEM enrichment layer. It is an added feature and
#     is not represented as the paper's pre-model sliding-window aggregation.
#     """
#     src_col = find_feature_column(df, ["src_ip", "source_ip", "source address", "source ip", "srcip"])
#     dst_col = find_feature_column(df, ["dst_ip", "destination_ip", "destination address", "destination ip", "dstip"])
#     if src_col is None and dst_col is None:
#         return {}
#     src_values = df[src_col].astype(str) if src_col else pd.Series([""] * len(df), index=df.index)
#     dst_values = df[dst_col].astype(str) if dst_col else pd.Series([""] * len(df), index=df.index)
#     threat_src_counts = src_values.iloc[threat_indices].value_counts().to_dict() if src_col else {}
#     threat_dst_counts = dst_values.iloc[threat_indices].value_counts().to_dict() if dst_col else {}
#     correlations = {}
#     for idx in threat_indices:
#         source = src_values.iloc[int(idx)] if src_col else None
#         destination = dst_values.iloc[int(idx)] if dst_col else None
#         correlations[int(idx)] = {
#             "source_ip": source,
#             "destination_ip": destination,
#             "related_source_alerts": int(threat_src_counts.get(source, 0)) if src_col else 0,
#             "related_destination_alerts": int(threat_dst_counts.get(destination, 0)) if dst_col else 0,
#         }
#     return correlations


# def build_threat_meta(keep, scores, similarities, unusual_events, correlations=None):
#     correlations = correlations or {}
#     items = []
#     for index in keep:
#         score = float(scores[index])
#         item = {
#             "row": int(index) + 1,
#             "score": round(score, 6),
#             "score_label": "model score (not necessarily calibrated probability)",
#             "severity": severity_of(score),
#             "similarity_to_normal": round(float(similarities[index]), 6),
#             "similarity_to_reference": round(float(similarities[index]), 6),
#             "unusual_events": unusual_events.get(int(index), []),
#         }
#         item.update(correlations.get(int(index), {}))
#         items.append(item)
#     return items


# def _binary_labels(series):
#     """Map common benign/normal labels to 0 and all attack labels to 1."""
#     if pd.api.types.is_numeric_dtype(series):
#         return (pd.to_numeric(series, errors="coerce").fillna(0).to_numpy() != 0).astype(int)
#     normalized = series.astype(str).str.strip().str.lower()
#     return (~normalized.isin(NORMAL_LABELS)).astype(int).to_numpy()


# def compute_metrics(df_original, predictions, scores=None, row_mask=None):
#     """Compute classification and false-alarm metrics only when ground truth exists.

#     A supplied label/class/target column is ground truth. Metrics are omitted
#     rather than fabricated for an unlabeled CSV.
#     """
#     label_col = find_label_column(df_original)
#     if label_col is None:
#         return None
#     labels = df_original[label_col]
#     mask = labels.notna().to_numpy()
#     if row_mask is not None:
#         mask &= np.asarray(row_mask, dtype=bool)
#     if not mask.any():
#         return None
#     y_true = _binary_labels(labels.iloc[np.flatnonzero(mask)])
#     y_pred = np.asarray(predictions).astype(int).reshape(-1)[mask]
#     y_score = None
#     if scores is not None:
#         y_score = np.asarray(scores, dtype=float).reshape(-1)[mask]
#         y_score = np.nan_to_num(y_score, nan=0.0, posinf=1.0, neginf=0.0)
#     tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
#     fpr = fp / (fp + tn) if (fp + tn) else 0.0
#     tpr = tp / (tp + fn) if (tp + fn) else 0.0
#     specificity = tn / (tn + fp) if (tn + fp) else 0.0
#     try:
#         roc_auc = float(roc_auc_score(y_true, y_score)) if y_score is not None and len(np.unique(y_true)) == 2 else None
#     except Exception:
#         roc_auc = None
#     try:
#         pr_auc = float(average_precision_score(y_true, y_score)) if y_score is not None and len(np.unique(y_true)) == 2 else None
#     except Exception:
#         pr_auc = None
#     return {
#         "label_column": str(label_col),
#         "labelled_records": int(mask.sum()),
#         "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
#         "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
#         "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
#         "tpr": round(float(tpr), 6),
#         "fpr": round(float(fpr), 6),
#         "specificity": round(float(specificity), 6),
#         "balanced_accuracy": round(float(balanced_accuracy_score(y_true, y_pred)), 6),
#         "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
#         "mcc": round(float(matthews_corrcoef(y_true, y_pred)), 6),
#         "roc_auc": round(roc_auc, 6) if roc_auc is not None else None,
#         "pr_auc": round(pr_auc, 6) if pr_auc is not None else None,
#         "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
#     }


# def make_response(payload, label):
#     """Serialize once with strict JSON so NaN values cannot break the response."""
#     started = time.time()
#     body = json.dumps(_json_safe(payload), allow_nan=False, separators=(",", ":"))
#     print(f"[{label}] response ready: {len(body) / 1e6:.2f} MB; serialization {time.time() - started:.2f}s", flush=True)
#     return Response(content=body, media_type="application/json")


# # -----------------------------------------------------------------------------
# # API endpoints.
# # -----------------------------------------------------------------------------
# @app.get("/")
# def root():
#     return {"service": "AI-SIEM API", "version": "4.0", "docs": "/docs", "health": "/health"}


# @app.get("/health")
# def health():
#     return {"status": "ok", "service": "AI-SIEM API", "version": "4.0"}


# @app.get("/schema/{dataset}")
# def schema(dataset: DatasetEnum):
#     try:
#         artifacts = load_artifacts(dataset.value)
#         return {
#             "dataset": dataset.value,
#             "required_columns": required_columns(artifacts),
#             "optional_columns": ["label", "class", "target"],
#         }
#     except FileNotFoundError:
#         raise HTTPException(status_code=404, detail=f"No saved preprocessing artifacts found for {dataset.value}.")
#     except Exception as exc:
#         raise HTTPException(status_code=500, detail=f"Could not load dataset schema: {exc}")


# @app.post("/inspect")
# def inspect_dataset(dataset: DatasetEnum = Form(...), file: UploadFile = File(...)):
#     """Validate the CSV and return a compact profile plus a small data preview."""
#     try:
#         raw, size_bytes = read_raw_csv(file, MAX_ROWS)
#         artifacts = load_artifacts(dataset.value)
#         label_col = find_label_column(raw)
#         feature_frame = raw.drop(columns=[label_col]) if label_col else raw
#         missing_required = [c for c in required_columns(artifacts) if c not in raw.columns]
#         numeric_cols = feature_frame.select_dtypes(include=[np.number]).columns.tolist()
#         categorical_cols = [c for c in feature_frame.columns if c not in numeric_cols]
#         missing_cells = int(feature_frame.isna().sum().sum())
#         # Treat +/- infinity as invalid numeric values as well.
#         if numeric_cols:
#             missing_cells += int(np.isinf(feature_frame[numeric_cols].to_numpy(dtype=float, copy=True)).sum())
#         preview = raw.head(8).astype(object).where(pd.notna(raw.head(8)), None).to_dict(orient="records")
#         return {
#             "dataset": dataset.value,
#             "filename": file.filename or "uploaded.csv",
#             "size_bytes": int(size_bytes),
#             "total_records": int(len(raw)),
#             "total_columns": int(len(raw.columns)),
#             "feature_columns": int(len(feature_frame.columns)),
#             "numeric_features": int(len(numeric_cols)),
#             "categorical_features": int(len(categorical_cols)),
#             "missing_cells": missing_cells,
#             "duplicate_rows": int(raw.duplicated().sum()),
#             "label_column": str(label_col) if label_col else None,
#             "drift": compare_dataset_profile(dataset.value, feature_frame),
#             "schema_valid": len(missing_required) == 0,
#             "missing_required_columns": missing_required[:30],
#             "preview_columns": [str(c) for c in raw.columns],
#             "preview_rows": preview,
#         }
#     except InputError as exc:
#         raise HTTPException(status_code=422, detail=str(exc))
#     except Exception as exc:
#         raise HTTPException(status_code=500, detail=f"Dataset inspection failed: {exc}")


# @app.post("/predict")
# def predict(
#     dataset: DatasetEnum = Form(...),
#     model_type: ModelEnum = Form(...),
#     file: UploadFile = File(...),
# ):
#     try:
#         with SCAN_LOCK:
#             started = time.time()
#             dataset_name = dataset.value
#             original, features, artifacts = read_and_prepare(file, dataset_name)
#             predictions, scores, similarities, unusual_events, score_kind = scan_in_chunks(
#                 features, artifacts, dataset_name, model_type.value
#             )
#             predicted_labels = ["normal" if int(value) == 0 else "attack" for value in predictions]
#             total_records = len(predicted_labels)
#             threat_count = int(predictions.sum())
#             normal_count = total_records - threat_count
#             original_with_predictions = original.copy()
#             original_with_predictions["predicted_status"] = predicted_labels

#             threat_indices = np.flatnonzero(predictions == 1)
#             keep = threat_indices
#             if MAX_THREAT_ROWS and len(threat_indices) > MAX_THREAT_ROWS:
#                 selected = np.argsort(-scores[threat_indices])[:MAX_THREAT_ROWS]
#                 keep = np.sort(threat_indices[selected])

#             threat_frame = original_with_predictions.iloc[keep].astype(object)
#             threat_frame = threat_frame.where(pd.notna(threat_frame), None)
#             threat_records = threat_frame.to_dict(orient="records")
#             correlations = build_alert_correlations(original, threat_indices)
#             threat_meta = build_threat_meta(keep, scores, similarities, unusual_events, correlations)
#             elapsed = round(time.time() - started, 3)
#             metrics = compute_metrics(original_with_predictions, predictions, scores)
#             drift = compare_dataset_profile(dataset_name, features)
#             summary = {
#                 "total_records": int(total_records),
#                 "normal_traffic": int(normal_count),
#                 "detected_threats": int(threat_count),
#                 "threat_rate": round(100.0 * threat_count / total_records, 3) if total_records else 0.0,
#                 "severity_counts": severity_counts(scores[threat_indices]),
#                 "threats_returned": int(len(threat_records)),
#                 "threats_truncated": len(threat_records) < threat_count,
#                 "dataset": dataset_name,
#                 "model_type": model_type.value,
#                 "elapsed_seconds": elapsed,
#                 "score_kind": score_kind,
#                 "score_note": "Displayed model scores are not guaranteed to be calibrated probabilities.",
#                 "chunk_rows": int(CHUNK_ROWS),
#                 "chunks_processed": int(math.ceil(total_records / CHUNK_ROWS)),
#                 "drift": drift,
#             }
#             scan_id, alert_ids = save_scan_and_alerts(
#                 dataset_name, model_type.value, file.filename or "uploaded.csv",
#                 summary, metrics, threat_records, threat_meta,
#             )
#             for item, alert_id in zip(threat_meta, alert_ids):
#                 item["alert_id"] = alert_id
#                 item["status"] = "new"
#             # Save this successful batch as the comparison baseline for the next upload.
#             save_dataset_profile(dataset_name, features)

#             payload = {
#                 "scan_id": scan_id,
#                 "summary": summary,
#                 "threat_details": threat_records,
#                 "threat_meta": threat_meta,
#                 "metrics": metrics,
#                 # These arrays let the browser append predictions to the original CSV
#                 # without sending all benign rows back in full JSON objects.
#                 "all_predictions": predicted_labels,
#                 "all_scores": np.round(scores.astype(float), 6).tolist(),
#             }
#             return make_response(payload, "predict")
#     except InputError as exc:
#         raise HTTPException(status_code=422, detail=str(exc))
#     except HTTPException:
#         raise
#     except Exception as exc:
#         print(f"[predict] failed: {type(exc).__name__}: {exc}", flush=True)
#         raise HTTPException(status_code=500, detail=f"Prediction failed: {exc}")


# @app.post("/compare")
# def compare(dataset: DatasetEnum = Form(...), file: UploadFile = File(...)):
#     """Compare every model on the same CSV and return row-level voting results.

#     A *unanimous threat* is a row where every model that successfully ran voted
#     Attack. This means complete model agreement, not guaranteed ground-truth
#     certainty. A *majority threat* is an attack vote majority without unanimity.
#     Rows with mixed votes that do not achieve an attack majority are left for
#     review rather than being silently called benign.
#     """
#     try:
#         with SCAN_LOCK:
#             dataset_name = dataset.value
#             original, features, artifacts = read_and_prepare(file, dataset_name, COMPARE_MAX_ROWS)

#             # Preprocess the CSV only once. Each model receives the same matrix,
#             # so its per-row votes can be compared fairly.
#             batches = [
#                 preprocess(features.iloc[start:start + CHUNK_ROWS], artifacts)[0]
#                 for start in range(0, len(features), CHUNK_ROWS)
#             ]
#             X_scaled = np.vstack(batches)
#             total = len(original)
#             model_rows = []
#             predictions_by_model = {}

#             # Execute all configured models. A failed model is excluded from
#             # the vote denominator and shown as an error in the comparison table.
#             for model in ModelEnum:
#                 model_started = time.time()
#                 try:
#                     model_predictions, model_scores, score_kind = run_model(
#                         dataset_name, model.value, X_scaled, artifacts["meta"], want_scores=True
#                     )
#                     model_predictions = np.asarray(model_predictions).astype(int).reshape(-1)
#                     model_scores = np.asarray(model_scores, dtype=float).reshape(-1)
#                     if len(model_predictions) != total:
#                         raise ValueError(
#                             f"Model returned {len(model_predictions)} predictions for {total} records."
#                         )
#                     predictions_by_model[model.value] = model_predictions
#                     threat_count = int(model_predictions.sum())
#                     metrics = compute_metrics(original, model_predictions, model_scores)
#                     result_row = {
#                         "model": model.value,
#                         "status": "ok",
#                         "threats": threat_count,
#                         "normal": total - threat_count,
#                         "threat_rate": round(100.0 * threat_count / total, 3) if total else 0.0,
#                         "seconds": round(time.time() - model_started, 3),
#                         "score_kind": score_kind,
#                     }
#                     if metrics:
#                         result_row["metrics"] = metrics
#                     model_rows.append(result_row)
#                 except Exception as exc:
#                     model_rows.append({"model": model.value, "status": "error", "detail": str(exc)})

#             successful_models = list(predictions_by_model.keys())
#             successful_count = len(successful_models)
#             consensus = None
#             agreement = None
#             review_records = []
#             confirmed_threat_records = []
#             majority_threat_records = []
#             threat_records = []
#             normal_records = []

#             if successful_count >= 2:
#                 # Stack model outputs so each CSV row has one vote per successful model.
#                 stacked = np.vstack([predictions_by_model[name] for name in successful_models])
#                 attack_votes = stacked.sum(axis=0)
#                 normal_votes = successful_count - attack_votes
#                 ties = attack_votes == normal_votes
#                 decisive_mask = ~ties
#                 majority_predictions = (attack_votes > normal_votes).astype(int)
#                 agreement_per_row = np.maximum(attack_votes, normal_votes) / successful_count
#                 consensus_scores = attack_votes / successful_count

#                 # Evaluate consensus on labelled, non-tied rows only (no tie is silently called normal).
#                 consensus_metrics = compute_metrics(
#                     original, majority_predictions, consensus_scores, row_mask=decisive_mask
#                 )
#                 label_column = find_label_column(original)

#                 def build_voted_record(index, decision):
#                     row_values = original.iloc[int(index)].to_dict()
#                     actual_label = row_values.pop(label_column, None) if label_column is not None else None
#                     attack_models = [name for name in successful_models if int(predictions_by_model[name][index]) == 1]
#                     normal_models = [name for name in successful_models if name not in attack_models]
#                     return {
#                         "row": int(index) + 1, "decision": decision,
#                         "attack_votes": int(attack_votes[index]), "normal_votes": int(normal_votes[index]),
#                         "models_compared": int(successful_count),
#                         "agreement_pct": round(float(agreement_per_row[index] * 100), 2),
#                         "models_voting_attack": attack_models, "models_voting_normal": normal_models,
#                         "model_votes": {name: ("Attack" if name in attack_models else "Normal") for name in successful_models},
#                         "actual_label": actual_label, "record": row_values,
#                     }

#                 # Requested buckets: Attack majority (>50%), exactly 50/50 Review, Normal majority (<50%).
#                 unanimous_indices = np.flatnonzero(attack_votes == successful_count)
#                 majority_indices = np.flatnonzero((attack_votes > normal_votes) & (attack_votes < successful_count))
#                 attack_majority_indices = np.flatnonzero(attack_votes > normal_votes)
#                 attack_majority_indices = sorted(attack_majority_indices, key=lambda i: (-int(attack_votes[i]), int(i)))
#                 threat_records = [build_voted_record(i, "unanimous_attack" if attack_votes[i] == successful_count else "majority_attack")
#                                 for i in attack_majority_indices[:MAX_CONSENSUS_PREVIEW]]
#                 confirmed_threat_records = [build_voted_record(i, "unanimous_attack")
#                                           for i in np.flatnonzero(attack_votes == successful_count)[:MAX_CONSENSUS_PREVIEW]]
#                 tie_indices = np.flatnonzero(ties)
#                 review_records = [build_voted_record(i, "review") for i in tie_indices[:MAX_CONSENSUS_PREVIEW]]
#                 normal_majority_indices = np.flatnonzero(normal_votes > attack_votes)
#                 normal_majority_indices = sorted(normal_majority_indices, key=lambda i: (-int(normal_votes[i]), int(i)))
#                 normal_records = [build_voted_record(i, "unanimous_normal" if normal_votes[i] == successful_count else "normal_majority")
#                                 for i in normal_majority_indices[:MAX_CONSENSUS_PREVIEW]]
#                 # Keep the legacy majority-only array for compatibility with any older UI code.
#                 majority_only_indices = np.flatnonzero((attack_votes > normal_votes) & (attack_votes < successful_count))
#                 majority_threat_records = [build_voted_record(i, "majority_attack") for i in majority_only_indices[:MAX_CONSENSUS_PREVIEW]]

#                 agreement = {
#                     "models_compared": int(successful_count),
#                     "unanimous_threat": int((attack_votes == successful_count).sum()),
#                     "unanimous_normal": int((normal_votes == successful_count).sum()),
#                     "split": int(((attack_votes > 0) & (normal_votes > 0)).sum()),
#                     "average_majority_agreement_pct": round(float(agreement_per_row.mean() * 100), 2) if total else 0.0,
#                 }

#                 for model_row in model_rows:
#                     if model_row.get("status") == "ok":
#                         model_prediction = predictions_by_model[model_row["model"]]
#                         same = model_prediction[decisive_mask] == majority_predictions[decisive_mask]
#                         model_row["agrees_with_majority"] = (
#                             round(100.0 * float(same.mean()), 2) if len(same) else None
#                         )

#                 consensus = {
#                     "models_compared": int(successful_count),
#                     "successful_models": successful_models,
#                     "total_records": int(total),
#                     "threats": int((majority_predictions == 1).sum()),
#                     "normal": int(((majority_predictions == 0) & decisive_mask).sum()),
#                     "unanimous_threats": int(len(unanimous_indices)),
#                     "majority_only_threats": int(len(majority_indices)),
#                     "unanimous_normal": int((normal_votes == successful_count).sum()),
#                     "tie_records": int(ties.sum()),
#                     "records_requiring_review": int(ties.sum()),
#                     "attack_majority_records": int((attack_votes > normal_votes).sum()),
#                     "normal_majority_records": int((normal_votes > attack_votes).sum()),
#                     "average_majority_agreement_pct": agreement["average_majority_agreement_pct"],
#                     "record_preview_limit": int(MAX_CONSENSUS_PREVIEW),
#                     "confirmed_records_returned": int(len(confirmed_threat_records)),
#                     "majority_records_returned": int(len(majority_threat_records)),
#                     "review_records_returned": int(len(review_records)),
#                     "normal_records_returned": int(len(normal_records)),
#                     "threat_records_returned": int(len(threat_records)),
#                     "tie_policy": "Tied votes are marked for review, not silently classified as normal.",
#                     "unanimous_definition": "Every model that successfully ran voted Attack for this CSV row.",
#                     "important_note": "Unanimous model agreement is a strong consensus signal, not proof of ground-truth malicious activity.",
#                     "metrics_excluding_ties": consensus_metrics,
#                 }

#             payload = {
#                 "dataset": dataset_name,
#                 "file": file.filename or "uploaded.csv",
#                 "total_records": int(total),
#                 "models": model_rows,
#                 "agreement": agreement,
#                 "consensus": consensus,
#                 # These contain actual input feature values plus model vote details.
#                 # If counts exceed the preview limit, the full count remains in consensus.
#                 "confirmed_threat_records": confirmed_threat_records,
#                 "majority_threat_records": majority_threat_records,
#                 "review_records": review_records,
#                 "threat_records": threat_records,
#                 "normal_records": normal_records,
#             }
#             return make_response(payload, "compare")
#     except InputError as exc:
#         raise HTTPException(status_code=422, detail=str(exc))
#     except HTTPException:
#         raise
#     except Exception as exc:
#         print(f"[compare] failed: {type(exc).__name__}: {exc}", flush=True)
#         raise HTTPException(status_code=500, detail=f"Model comparison failed: {exc}")


# @app.get("/history")
# def get_history(limit: int = Query(30, ge=1, le=200)):
#     with database() as conn:
#         rows = conn.execute(
#             "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
#         ).fetchall()
#     items = []
#     for row in rows:
#         metrics = json.loads(row["metrics_json"]) if row["metrics_json"] else None
#         items.append({
#             "id": int(row["id"]),
#             "created_at": row["created_at"],
#             "dataset": row["dataset"],
#             "model": row["model"],
#             "filename": row["filename"],
#             "total_records": int(row["total_records"]),
#             "normal_traffic": int(row["normal_traffic"]),
#             "detected_threats": int(row["detected_threats"]),
#             "elapsed_seconds": float(row["elapsed_seconds"]),
#             "metrics": metrics,
#         })
#     return {"items": items, "count": len(items)}


# @app.delete("/history")
# def clear_history():
#     with database() as conn:
#         conn.execute("DELETE FROM scans")
#     return {"status": "cleared"}


# @app.get("/alerts")
# def get_alerts(
#     status: Optional[str] = Query(None),
#     severity: Optional[str] = Query(None),
#     q: Optional[str] = Query(None, max_length=120),
#     limit: int = Query(100, ge=1, le=500),
#     offset: int = Query(0, ge=0),
# ):
#     clauses = []
#     params = []
#     if status and status.lower() != "all":
#         if status.lower() not in {"new", "reviewed", "resolved"}:
#             raise HTTPException(status_code=422, detail="status must be new, reviewed or resolved")
#         clauses.append("a.status = ?")
#         params.append(status.lower())
#     if severity and severity.lower() != "all":
#         if severity.lower() not in {"low", "medium", "high"}:
#             raise HTTPException(status_code=422, detail="severity must be low, medium or high")
#         clauses.append("a.severity = ?")
#         params.append(severity.lower())
#     if q:
#         clauses.append("(a.source_ip LIKE ? OR a.destination_ip LIKE ? OR CAST(a.row_number AS TEXT) LIKE ? OR a.record_json LIKE ?)")
#         pattern = f"%{q}%"
#         params.extend([pattern, pattern, pattern, pattern])
#     where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
#     with database() as conn:
#         total = conn.execute("SELECT COUNT(*) FROM alerts a" + where, params).fetchone()[0]
#         rows = conn.execute(
#             """SELECT a.*, s.dataset, s.model, s.filename
#                FROM alerts a JOIN scans s ON s.id=a.scan_id""" + where +
#             " ORDER BY a.id DESC LIMIT ? OFFSET ?",
#             params + [limit, offset],
#         ).fetchall()
#     items = []
#     for row in rows:
#         items.append({
#             "id": int(row["id"]),
#             "scan_id": int(row["scan_id"]),
#             "created_at": row["created_at"],
#             "row_number": int(row["row_number"]),
#             "severity": row["severity"],
#             "model_score": float(row["model_score"]),
#             "similarity_to_normal": row["similarity_to_normal"],
#             "source_ip": row["source_ip"],
#             "destination_ip": row["destination_ip"],
#             "status": row["status"],
#             "dataset": row["dataset"],
#             "model": row["model"],
#             "filename": row["filename"],
#             "record": json.loads(row["record_json"]),
#             "meta": json.loads(row["meta_json"]),
#         })
#     return {"items": items, "total": int(total), "limit": limit, "offset": offset}


# @app.patch("/alerts/{alert_id}")
# def update_alert(alert_id: int, payload: dict = Body(...)):
#     new_status = str(payload.get("status", "")).strip().lower()
#     if new_status not in {"new", "reviewed", "resolved"}:
#         raise HTTPException(status_code=422, detail="status must be new, reviewed or resolved")
#     with database() as conn:
#         cursor = conn.execute("UPDATE alerts SET status=? WHERE id=?", (new_status, alert_id))
#         if cursor.rowcount == 0:
#             raise HTTPException(status_code=404, detail="Alert not found")
#         row = conn.execute("SELECT id,status FROM alerts WHERE id=?", (alert_id,)).fetchone()
#     return {"id": int(row["id"]), "status": row["status"]}


# # Operational endpoint: this confirms the API is up and lists supported combinations.
# # It does not claim all large model files are already loaded into RAM.
# @app.get("/capabilities")
# def capabilities():
#     return {
#         "datasets": [item.value for item in DatasetEnum],
#         "models": [item.value for item in ModelEnum],
#         "max_upload_mb": MAX_UPLOAD_MB,
#         "max_rows": MAX_ROWS,
#         "compare_max_rows": COMPARE_MAX_ROWS,
#         "model_loading": "lazy",
#         "database_path_configured": True,
#     }


"""AI-SIEM backend (FastAPI).

Preserves the preprocessing contract used to train the supplied model artifacts.
Do not replace the fitted encoder/vectorizer/basepoint/scaler pipeline unless all
models are retrained with the new input representation.

Includes zero-LLM Universal Company CSV Intelligence. It compares an uploaded
company CSV with all three saved dataset schemas, recommends the closest schema,
and can run inference only when every required input is mapped and type checks pass.
The fitted encoder/vectorizer/basepoint/scaler/model pipeline remains unchanged.
"""

import os
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
os.environ.setdefault("TF_ENABLE_ONEDNN_OPTS", "0")

import json
import math
import os.path
import pickle
import re
import shutil
import sqlite3
import threading
import time
from datetime import datetime, timezone
from enum import Enum
from contextlib import contextmanager
from difflib import SequenceMatcher
from functools import lru_cache
from typing import Optional

import joblib
import numpy as np
import pandas as pd
from fastapi import Body, FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from huggingface_hub import hf_hub_download
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.metrics.pairwise import cosine_similarity

# -----------------------------------------------------------------------------
# Configuration
# -----------------------------------------------------------------------------
BASE_DIR = os.getenv("MODEL_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "saved_models")
HF_REPO = os.getenv("HF_REPO", "Rithvik-3103/cyber-ann-models")
HF_TOKEN = os.getenv("HF_TOKEN") or None
MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "30"))
MAX_THREAT_ROWS = int(os.getenv("MAX_THREAT_ROWS", "2000"))
MAX_ROWS = int(os.getenv("MAX_ROWS", "100000"))
COMPARE_MAX_ROWS = int(os.getenv("COMPARE_MAX_ROWS", "30000"))
CHUNK_ROWS = int(os.getenv("CHUNK_ROWS", "20000"))
MAX_CONSENSUS_PREVIEW = int(os.getenv("MAX_CONSENSUS_PREVIEW", "250"))
SEVERITY_BANDS = ((0.90, "high"), (0.70, "medium"))
DB_PATH = os.getenv("DATABASE_PATH") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "ai_siem.db")

os.makedirs(BASE_DIR, exist_ok=True)
os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
SCAN_LOCK = threading.Lock()

# -----------------------------------------------------------------------------
# SQLite persistence
# -----------------------------------------------------------------------------
def db_connect():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def database():
    conn = db_connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_database():
    with database() as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                dataset TEXT NOT NULL,
                model TEXT NOT NULL,
                filename TEXT NOT NULL,
                total_records INTEGER NOT NULL,
                normal_traffic INTEGER NOT NULL,
                detected_threats INTEGER NOT NULL,
                elapsed_seconds REAL NOT NULL,
                metrics_json TEXT
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                row_number INTEGER NOT NULL,
                severity TEXT NOT NULL,
                model_score REAL NOT NULL,
                similarity_to_normal REAL,
                source_ip TEXT,
                destination_ip TEXT,
                status TEXT NOT NULL DEFAULT 'new',
                record_json TEXT NOT NULL,
                meta_json TEXT NOT NULL,
                FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
            )"""
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_scan ON alerts(scan_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)")
        conn.execute(
            """CREATE TABLE IF NOT EXISTS dataset_profiles (
                dataset TEXT PRIMARY KEY,
                updated_at TEXT NOT NULL,
                profile_json TEXT NOT NULL
            )"""
        )


init_database()


def _json_safe(value):
    if value is None:
        return None
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, np.integer):
        return int(value)
    if isinstance(value, (np.floating, float)):
        number = float(value)
        return number if math.isfinite(number) else None
    if isinstance(value, (np.bool_, bool)):
        return bool(value)
    if pd.isna(value):
        return None
    if isinstance(value, (pd.Timestamp, datetime)):
        return value.isoformat()
    return value


def save_scan_and_alerts(dataset, model, filename, summary, metrics, records, metadata):
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with database() as conn:
        cursor = conn.execute(
            """INSERT INTO scans
               (created_at,dataset,model,filename,total_records,normal_traffic,
                detected_threats,elapsed_seconds,metrics_json)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                created_at, dataset, model, filename,
                int(summary["total_records"]), int(summary["normal_traffic"]),
                int(summary["detected_threats"]), float(summary["elapsed_seconds"]),
                json.dumps(_json_safe(metrics), separators=(",", ":")) if metrics else None,
            ),
        )
        scan_id = int(cursor.lastrowid)
        alert_ids = []
        for record, meta in zip(records, metadata):
            cursor = conn.execute(
                """INSERT INTO alerts
                   (scan_id,created_at,row_number,severity,model_score,similarity_to_normal,
                    source_ip,destination_ip,status,record_json,meta_json)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    scan_id, created_at, int(meta["row"]), str(meta["severity"]),
                    float(meta.get("score", 0.0)), float(meta.get("similarity_to_normal", 0.0)),
                    str(meta["source_ip"]) if meta.get("source_ip") is not None else None,
                    str(meta["destination_ip"]) if meta.get("destination_ip") is not None else None,
                    "new",
                    json.dumps(_json_safe(record), separators=(",", ":")),
                    json.dumps(_json_safe(meta), separators=(",", ":")),
                ),
            )
            alert_ids.append(int(cursor.lastrowid))
    return scan_id, alert_ids

# -----------------------------------------------------------------------------
# FastAPI and CORS
# -----------------------------------------------------------------------------
app = FastAPI(title="AI-SIEM Multi-Dataset Intrusion Detection API", version="4.1.0")
raw_origins = os.getenv("ALLOWED_ORIGINS", "*")
origins = [origin.strip().rstrip("/") for origin in raw_origins.split(",") if origin.strip()]
if not origins:
    origins = ["*"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class DatasetEnum(str, Enum):
    nsl_kdd = "nsl_kdd"
    cicids2017 = "cicids2017"
    unsw_nb15 = "unsw_nb15"


class ModelEnum(str, Enum):
    svm = "svm"
    knn = "knn"
    random_forest = "random_forest"
    naive_bayes = "naive_bayes"
    decision_tree = "decision_tree"
    fcnn = "fcnn"
    cnn = "cnn"
    lstm = "lstm"

# -----------------------------------------------------------------------------
# Model artifact loading
# -----------------------------------------------------------------------------
def ensure_file(filename):
    path = os.path.join(BASE_DIR, filename)
    if os.path.isfile(path):
        return path
    print(f"[HF] Downloading {filename} from {HF_REPO}", flush=True)
    try:
        downloaded_path = hf_hub_download(
            repo_id=HF_REPO, repo_type="model", filename=filename, token=HF_TOKEN
        )
        shutil.copy2(downloaded_path, path)
        print(f"[HF] Download successful: {filename}", flush=True)
        return path
    except Exception as exc:
        print(f"[HF] Download failed: {filename}: {type(exc).__name__}: {exc}", flush=True)
        raise


def sanitize(name):
    return re.sub(r"[^0-9a-zA-Z]+", "_", str(name).strip()).strip("_").lower()


class EventEncoder:
    """Restores the fitted feature-to-event-token encoder saved during training."""
    def __init__(self, n_bins=10):
        self.n_bins = n_bins
        self.num_cols, self.cat_cols, self.edges = [], [], {}

    def transform(self, df):
        columns = []
        for col in self.num_cols:
            edges = self.edges[col]
            values = df[col].to_numpy(dtype=np.float64)
            indices = np.searchsorted(edges, values, side="left")
            lookup = np.array([f"{sanitize(col)}_b{i}" for i in range(len(edges) + 1)], dtype=object)
            columns.append(lookup[indices])
        for col in self.cat_cols:
            values = (
                df[col].astype(str).str.strip().str.lower()
                .str.replace(r"\s+", "_", regex=True)
            )
            columns.append((sanitize(col) + "_" + values).to_numpy(dtype=object))
        if not columns:
            raise ValueError("The saved event encoder has no configured input columns.")
        matrix = np.column_stack(columns)
        return [" ".join(row) for row in matrix]

    def load_state(self, state_dict):
        self.n_bins = state_dict["n_bins"]
        self.num_cols = state_dict["num_cols"]
        self.cat_cols = state_dict["cat_cols"]
        self.edges = state_dict["edges"]
        return self


def clean_dataframe(df):
    cleaned = df.replace([np.inf, -np.inf], np.nan).copy()
    for col in cleaned.select_dtypes(include=[np.number]).columns:
        if cleaned[col].isna().any():
            median = cleaned[col].median()
            cleaned[col] = cleaned[col].fillna(0 if pd.isna(median) else median)
    for col in [c for c in cleaned.columns if not pd.api.types.is_numeric_dtype(cleaned[c])]:
        if cleaned[col].isna().any():
            mode = cleaned[col].mode()
            cleaned[col] = cleaned[col].fillna(mode.iloc[0] if not mode.empty else "unknown")
    return cleaned


def to_sequence(X, steps=32):
    n_rows, n_features = X.shape
    padding = (-n_features) % steps
    if padding:
        X = np.hstack([X, np.zeros((n_rows, padding), dtype=X.dtype)])
    return X.reshape(n_rows, steps, -1)


@lru_cache(maxsize=3)
def load_artifacts(prefix):
    def load_pickle(suffix):
        with open(ensure_file(f"{prefix}_{suffix}.pkl"), "rb") as handle:
            return pickle.load(handle)

    encoder = EventEncoder().load_state(load_pickle("event_encoder"))
    vectorizer = load_pickle("vectorizer")
    basepoint = load_pickle("basepoint")
    scaler = load_pickle("scaler")
    meta = load_pickle("meta")
    try:
        feature_names = np.asarray(vectorizer.get_feature_names_out())
    except Exception:
        feature_names = None
    basepoint_dense = basepoint.toarray() if hasattr(basepoint, "toarray") else basepoint
    basepoint_vector = np.asarray(basepoint_dense, dtype=np.float64).reshape(-1)
    return {
        "enc": encoder, "vec": vectorizer, "basepoint": basepoint,
        "scaler": scaler, "meta": meta, "feature_names": feature_names,
        "bp_vec": basepoint_vector,
    }


@lru_cache(maxsize=3)
def load_dl_model(filename):
    import tensorflow as tf
    return tf.keras.models.load_model(ensure_file(filename), compile=False)


@lru_cache(maxsize=8)
def load_ml_model(filename):
    return joblib.load(ensure_file(filename))


def preprocess(df, artifacts):
    event_documents = artifacts["enc"].transform(df)
    event_vectors = artifacts["vec"].transform(event_documents)
    similarities = cosine_similarity(event_vectors, artifacts["basepoint"]).astype(np.float32)
    dense_vectors = event_vectors.toarray()
    profile_features = np.hstack([dense_vectors, similarities])
    scaled = artifacts["scaler"].transform(profile_features).astype(np.float32)
    clip_value = float(artifacts["meta"].get("clip", 10.0))
    np.clip(scaled, -clip_value, clip_value, out=scaled)
    return scaled, dense_vectors, similarities.max(axis=1)


class InputError(ValueError):
    pass


def required_columns(artifacts):
    return [str(c) for c in (*artifacts["enc"].num_cols, *artifacts["enc"].cat_cols)]


def check_required_columns(df, artifacts, dataset_name):
    required = required_columns(artifacts)
    present = {str(c) for c in df.columns}
    missing = [col for col in required if col not in present]
    if missing:
        shown = ", ".join(repr(col) for col in missing[:10])
        more = f" (and {len(missing) - 10} more)" if len(missing) > 10 else ""
        raise InputError(
            f"Your CSV is missing {len(missing)} of the {len(required)} columns the {dataset_name} "
            f"model needs: {shown}{more}. Check the dataset selection and CSV file."
        )

LABEL_NAMES = {
    "label", "class", "target", "attack_label", "is_attack", "isattack",
    "traffic_label", "class_label", "target_label", "binary_label",
    "attack_cat", "attack_type", "is_malicious", "malicious_label",
}
NORMAL_LABELS = {
    "normal", "benign", "0", "0.0", "false", "none", "legitimate", "clean",
    "no attack", "no_attack", "non attack", "nonattack", "non-attack", "non_attack",
}


def find_label_column(df):
    for col in df.columns:
        normalized = re.sub(r"[^a-z0-9]+", "_", str(col).strip().lower()).strip("_")
        if normalized in LABEL_NAMES:
            return col
    return None


def read_raw_csv(upload, max_rows):
    upload.file.seek(0, os.SEEK_END)
    size = upload.file.tell()
    upload.file.seek(0)
    if size > MAX_UPLOAD_MB * 1024 * 1024:
        raise InputError(f"File is {size / 1024 / 1024:.1f} MB. Server limit: {MAX_UPLOAD_MB} MB.")
    try:
        raw = pd.read_csv(upload.file, nrows=max_rows + 1, low_memory=False)
    except Exception as exc:
        raise InputError(f"Could not read the uploaded file as CSV: {exc}")
    if raw.empty:
        raise InputError("The uploaded CSV has no data rows.")
    if len(raw) > max_rows:
        raise InputError(f"CSV exceeds the {max_rows:,}-row limit. Upload a smaller sample or split the file.")
    raw.columns = [str(c).strip() for c in raw.columns]
    return raw, size


def read_and_prepare(upload, dataset_name, max_rows=None):
    raw, _ = read_raw_csv(upload, max_rows or MAX_ROWS)
    label_col = find_label_column(raw)
    labels = raw[label_col].copy() if label_col is not None else None
    features = raw.drop(columns=[label_col]) if label_col is not None else raw.copy()
    cleaned = clean_dataframe(features)
    artifacts = load_artifacts(dataset_name)
    check_required_columns(cleaned, artifacts, dataset_name)
    original = cleaned.copy()
    if labels is not None:
        original[label_col] = labels.to_numpy()
    return original, cleaned, artifacts

# -----------------------------------------------------------------------------
# Dataset drift screening
# -----------------------------------------------------------------------------
def numeric_profile(df):
    result = {}
    for column in df.select_dtypes(include=[np.number]).columns:
        values = pd.to_numeric(df[column], errors="coerce").replace([np.inf, -np.inf], np.nan).dropna()
        if values.empty:
            continue
        result[str(column)] = {
            "mean": float(values.mean()), "std": float(values.std(ddof=0)),
            "median": float(values.median()), "p10": float(values.quantile(0.10)),
            "p90": float(values.quantile(0.90)), "count": int(values.size),
        }
    return result


def compare_dataset_profile(dataset_name, df):
    current = numeric_profile(df)
    with database() as conn:
        row = conn.execute(
            "SELECT updated_at,profile_json FROM dataset_profiles WHERE dataset=?", (dataset_name,)
        ).fetchone()
    if row is None:
        return {
            "has_baseline": False, "features_checked": 0, "changed_features": [],
            "changed_feature_count": 0,
            "message": "No previous successful scan is available as a baseline.",
        }
    baseline = json.loads(row["profile_json"])
    changed = []
    checked = 0
    for column, stats in current.items():
        old = baseline.get(column)
        if not old:
            continue
        checked += 1
        old_std = float(old.get("std", 0.0))
        scale = old_std if old_std > 1e-9 else max(abs(float(old.get("mean", 0.0))), 1.0)
        mean_shift = abs(float(stats["mean"]) - float(old.get("mean", 0.0))) / scale
        if mean_shift >= 1.0:
            changed.append({"feature": column, "mean_shift_in_baseline_std": round(mean_shift, 3)})
    changed.sort(key=lambda item: item["mean_shift_in_baseline_std"], reverse=True)
    return {
        "has_baseline": True, "baseline_updated_at": row["updated_at"],
        "features_checked": checked, "changed_features": changed[:15],
        "changed_feature_count": len(changed),
        "changed_feature_rate": round(100.0 * len(changed) / checked, 2) if checked else 0.0,
        "threshold": "absolute mean shift >= 1 baseline standard deviation (heuristic)",
        "message": "Potential feature-distribution shift detected." if changed else "No large mean shift detected by this screening check.",
    }


def save_dataset_profile(dataset_name, df):
    profile = numeric_profile(df)
    updated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with database() as conn:
        conn.execute(
            """INSERT INTO dataset_profiles(dataset,updated_at,profile_json) VALUES(?,?,?)
               ON CONFLICT(dataset) DO UPDATE SET updated_at=excluded.updated_at,profile_json=excluded.profile_json""",
            (dataset_name, updated_at, json.dumps(profile, separators=(",", ":"))),
        )

# -----------------------------------------------------------------------------
# Prediction helpers
# -----------------------------------------------------------------------------
def predict_fcnn(model, X_scaled, dataset_name):
    probabilities = np.asarray(model.predict(X_scaled, batch_size=1024, verbose=0)).reshape(-1)
    if dataset_name == "cicids2017":
        scores = np.power(probabilities, 0.65)
        predictions = (scores >= 0.01).astype(int)
    else:
        scores = probabilities
        predictions = (probabilities >= 0.5).astype(int)
    return predictions, scores


def predict_cnn_lstm(model, X_scaled, model_type, meta):
    if model_type == "cnn":
        model_input = X_scaled[..., np.newaxis]
    elif model_type == "lstm":
        model_input = to_sequence(X_scaled, steps=int(meta.get("lstm_steps", 32)))
    else:
        model_input = X_scaled
    scores = np.asarray(model.predict(model_input, batch_size=1024, verbose=0)).reshape(-1)
    return (scores >= 0.5).astype(int), scores


def predict_ml_model(model, X_scaled, want_scores=True):
    predictions = np.asarray(model.predict(X_scaled)).astype(int).reshape(-1)
    scores = None
    score_kind = "class_output"
    if want_scores and hasattr(model, "predict_proba"):
        try:
            probabilities = np.asarray(model.predict_proba(X_scaled))
            classes = list(getattr(model, "classes_", [0, 1]))
            column = classes.index(1) if 1 in classes else probabilities.shape[1] - 1
            scores = probabilities[:, column]
            score_kind = "probability_output"
        except Exception:
            scores = None
    if want_scores and scores is None and hasattr(model, "decision_function"):
        try:
            decision = np.asarray(model.decision_function(X_scaled)).reshape(-1)
            scores = 1.0 / (1.0 + np.exp(-np.clip(decision, -30, 30)))
            score_kind = "transformed_decision_score"
        except Exception:
            scores = None
    if scores is None:
        scores = predictions.astype(float)
    return predictions, np.asarray(scores, dtype=float).reshape(-1), score_kind


def run_model(dataset_name, model_name, X_scaled, meta, want_scores=True):
    if model_name == "fcnn":
        model = load_dl_model(f"{dataset_name}_dl_fcnn.keras")
        predictions, scores = predict_fcnn(model, X_scaled, dataset_name)
        return predictions, scores, "model_output"
    if model_name in ("cnn", "lstm"):
        model = load_dl_model(f"{dataset_name}_dl_{model_name}.keras")
        predictions, scores = predict_cnn_lstm(model, X_scaled, model_name, meta)
        return predictions, scores, "model_output"
    model = load_ml_model(f"{dataset_name}_ml_{model_name}.pkl")
    return predict_ml_model(model, X_scaled, want_scores)


def top_events(dense_rows, artifacts, top_k=3):
    names = artifacts["feature_names"]
    basepoint = artifacts["bp_vec"]
    if names is None or basepoint.shape[0] != dense_rows.shape[1]:
        return [[] for _ in range(len(dense_rows))]
    delta = dense_rows - basepoint
    indices = np.argsort(-delta, axis=1)[:, :top_k]
    return [[str(names[col]) for col in cols if delta[row, col] > 0] for row, cols in enumerate(indices)]


def scan_in_chunks(df, artifacts, dataset_name, model_name):
    row_count = len(df)
    predictions = np.zeros(row_count, dtype=int)
    scores = np.zeros(row_count, dtype=np.float64)
    similarities = np.zeros(row_count, dtype=np.float32)
    unusual_events = {}
    score_kind = "model_output"
    for start in range(0, row_count, CHUNK_ROWS):
        end = min(row_count, start + CHUNK_ROWS)
        X_scaled, X_dense, similarity = preprocess(df.iloc[start:end], artifacts)
        batch_predictions, batch_scores, score_kind = run_model(dataset_name, model_name, X_scaled, artifacts["meta"])
        batch_predictions = np.asarray(batch_predictions).astype(int).reshape(-1)
        batch_scores = np.nan_to_num(np.asarray(batch_scores, dtype=np.float64).reshape(-1), nan=0.0, posinf=1.0, neginf=0.0)
        if len(batch_predictions) != end - start or len(batch_scores) != end - start:
            raise ValueError(f"{model_name} returned an unexpected prediction count for this batch.")
        predictions[start:end] = batch_predictions
        scores[start:end] = batch_scores
        similarities[start:end] = similarity
        threat_offsets = np.flatnonzero(batch_predictions == 1)
        if len(threat_offsets):
            for offset, event_names in zip(threat_offsets, top_events(X_dense[threat_offsets], artifacts)):
                unusual_events[start + int(offset)] = event_names
        print(f"[{dataset_name}/{model_name}] processed {end:,}/{row_count:,} rows", flush=True)
    return predictions, scores, similarities, unusual_events, score_kind


def severity_of(score):
    for threshold, label in SEVERITY_BANDS:
        if score >= threshold:
            return label
    return "low"


def severity_counts(scores):
    counts = {"high": 0, "medium": 0, "low": 0}
    remaining = np.ones(len(scores), dtype=bool)
    for threshold, label in SEVERITY_BANDS:
        selected = remaining & (scores >= threshold)
        counts[label] = int(selected.sum())
        remaining &= ~selected
    counts["low"] = int(remaining.sum())
    return counts


def find_feature_column(df, candidates):
    lookup = {re.sub(r"[^a-z0-9]+", "", str(col).lower()): col for col in df.columns}
    for candidate in candidates:
        key = re.sub(r"[^a-z0-9]+", "", candidate.lower())
        if key in lookup:
            return lookup[key]
    return None


def build_alert_correlations(df, threat_indices):
    src_col = find_feature_column(df, ["src_ip", "source_ip", "source address", "source ip", "srcip"])
    dst_col = find_feature_column(df, ["dst_ip", "destination_ip", "destination address", "destination ip", "dstip"])
    if src_col is None and dst_col is None:
        return {}
    src_values = df[src_col].astype(str) if src_col else pd.Series([""] * len(df), index=df.index)
    dst_values = df[dst_col].astype(str) if dst_col else pd.Series([""] * len(df), index=df.index)
    threat_src_counts = src_values.iloc[threat_indices].value_counts().to_dict() if src_col else {}
    threat_dst_counts = dst_values.iloc[threat_indices].value_counts().to_dict() if dst_col else {}
    correlations = {}
    for idx in threat_indices:
        source = src_values.iloc[int(idx)] if src_col else None
        destination = dst_values.iloc[int(idx)] if dst_col else None
        correlations[int(idx)] = {
            "source_ip": source, "destination_ip": destination,
            "related_source_alerts": int(threat_src_counts.get(source, 0)) if src_col else 0,
            "related_destination_alerts": int(threat_dst_counts.get(destination, 0)) if dst_col else 0,
        }
    return correlations


def build_threat_meta(keep, scores, similarities, unusual_events, correlations=None):
    correlations = correlations or {}
    items = []
    for index in keep:
        score = float(scores[index])
        item = {
            "row": int(index) + 1, "score": round(score, 6),
            "score_label": "model score (not necessarily calibrated probability)",
            "severity": severity_of(score),
            "similarity_to_normal": round(float(similarities[index]), 6),
            "similarity_to_reference": round(float(similarities[index]), 6),
            "unusual_events": unusual_events.get(int(index), []),
        }
        item.update(correlations.get(int(index), {}))
        items.append(item)
    return items


def _binary_labels(series):
    if pd.api.types.is_numeric_dtype(series):
        return (pd.to_numeric(series, errors="coerce").fillna(0).to_numpy() != 0).astype(int)
    normalized = series.astype(str).str.strip().str.lower()
    return (~normalized.isin(NORMAL_LABELS)).astype(int).to_numpy()


def compute_metrics(df_original, predictions, scores=None, row_mask=None):
    label_col = find_label_column(df_original)
    if label_col is None:
        return None
    labels = df_original[label_col]
    mask = labels.notna().to_numpy()
    if row_mask is not None:
        mask &= np.asarray(row_mask, dtype=bool)
    if not mask.any():
        return None
    y_true = _binary_labels(labels.iloc[np.flatnonzero(mask)])
    y_pred = np.asarray(predictions).astype(int).reshape(-1)[mask]
    y_score = None
    if scores is not None:
        y_score = np.asarray(scores, dtype=float).reshape(-1)[mask]
        y_score = np.nan_to_num(y_score, nan=0.0, posinf=1.0, neginf=0.0)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    tpr = tp / (tp + fn) if (tp + fn) else 0.0
    specificity = tn / (tn + fp) if (tn + fp) else 0.0
    try:
        roc_auc = float(roc_auc_score(y_true, y_score)) if y_score is not None and len(np.unique(y_true)) == 2 else None
    except Exception:
        roc_auc = None
    try:
        pr_auc = float(average_precision_score(y_true, y_score)) if y_score is not None and len(np.unique(y_true)) == 2 else None
    except Exception:
        pr_auc = None
    return {
        "label_column": str(label_col), "labelled_records": int(mask.sum()),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
        "tpr": round(float(tpr), 6), "fpr": round(float(fpr), 6),
        "specificity": round(float(specificity), 6),
        "balanced_accuracy": round(float(balanced_accuracy_score(y_true, y_pred)), 6),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
        "mcc": round(float(matthews_corrcoef(y_true, y_pred)), 6),
        "roc_auc": round(roc_auc, 6) if roc_auc is not None else None,
        "pr_auc": round(pr_auc, 6) if pr_auc is not None else None,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def make_response(payload, label):
    started = time.time()
    body = json.dumps(_json_safe(payload), allow_nan=False, separators=(",", ":"))
    print(f"[{label}] response ready: {len(body) / 1e6:.2f} MB; serialization {time.time() - started:.2f}s", flush=True)
    return Response(content=body, media_type="application/json")

# -----------------------------------------------------------------------------
# Universal Company CSV Intelligence (zero-LLM)
# -----------------------------------------------------------------------------
# Mappings are cautious suggestions only. Feature meaning, units and direction
# must be reviewed before any mapping is used for inference.
UNIVERSAL_FEATURE_ALIAS_GROUPS = {
    # NSL-KDD / KDD-style connection features.
    "duration": ["session_duration", "connection_duration", "connection_time"],
    "protocoltype": ["protocol_name", "network_protocol", "protocol_type_name"],
    "protocol": ["protocol_name", "network_protocol", "protocol_type_name"],
    "service": ["application_service", "service_type", "app_service"],
    "flag": ["connection_state", "tcp_connection_flag", "connection_flag"],
    "srcbytes": ["outbound_bytes", "source_bytes", "bytes_sent"],
    "dstbytes": ["inbound_bytes", "destination_bytes", "bytes_received"],
    "land": ["same_host_port_flag", "land_flag"],
    "wrongfragment": ["malformed_fragment_count", "wrong_fragment_count"],
    "urgent": ["urgent_packet_count", "urgent_packets"],
    "hot": ["hot_activity_count", "hot_indicators"],
    "numfailedlogins": ["failed_login_count", "failed_logins", "login_failure_count"],
    "loggedin": ["login_success_flag", "is_logged_in", "logged_in_flag"],
    "numcompromised": ["compromised_condition_count", "compromised_count"],
    "rootshell": ["root_shell_flag", "root_shell_access"],
    "suattempted": ["su_attempt_count", "su_attempts"],
    "numroot": ["root_access_count", "root_count"],
    "numfilecreations": ["file_creation_count", "files_created"],
    "numshells": ["shell_count", "shell_session_count"],
    "numaccessfiles": ["access_file_count", "access_files_count"],
    "numoutboundcmds": ["outbound_command_count", "outgoing_command_count"],
    "ishostlogin": ["host_login_flag", "is_host_login_flag"],
    "isguestlogin": ["guest_login_flag", "is_guest_login_flag"],
    "count": ["connection_count", "recent_connection_count"],
    "srvcount": ["service_connection_count", "same_service_connection_count"],
    "serrorrate": ["connection_error_rate", "syn_error_rate"],
    "srvserrorrate": ["service_connection_error_rate", "service_syn_error_rate"],
    "rerrorrate": ["reset_error_rate", "connection_reject_rate"],
    "srvrerrorrate": ["service_reset_error_rate", "service_reject_rate"],
    "samesrvrate": ["same_service_rate", "same_application_rate"],
    "diffsrvrate": ["different_service_rate", "different_application_rate"],
    "srvdiffhostrate": ["service_host_diversity_rate", "service_different_host_rate"],
    "dsthostcount": ["destination_host_connection_count", "destination_connection_count"],
    "dsthostsrvcount": ["destination_host_service_count", "destination_host_same_service_count"],
    "dsthostsamesrvrate": ["destination_host_same_service_ratio", "destination_host_same_service_rate"],
    "dsthostdiffsrvrate": ["destination_host_different_service_ratio", "destination_host_different_service_rate"],
    "dsthostsamesrcportrate": ["destination_host_same_source_port_ratio", "destination_host_same_source_port_rate"],
    "dsthostsrvdiffhostrate": ["destination_host_service_different_host_ratio", "destination_host_service_different_host_rate"],
    "dsthostserrorrate": ["destination_host_syn_error_ratio", "destination_host_syn_error_rate"],
    "dsthostsrvserrorrate": ["destination_host_service_syn_error_ratio", "destination_host_service_syn_error_rate"],
    "dsthostrerrorrate": ["destination_host_reject_error_ratio", "destination_host_reject_error_rate"],
    "dsthostsrvrerrorrate": ["destination_host_service_reject_error_ratio", "destination_host_service_reject_error_rate"],

    # CICIDS2017-style flow features. Unit-bearing aliases are intentionally explicit.
    "flowduration": ["flow_time_microseconds", "connection_duration_microseconds", "duration_microseconds"],
    "totalfwdpackets": ["forward_packet_count", "fwd_packet_count", "outbound_packet_count"],
    "totalbackwardpackets": ["backward_packet_count", "bwd_packet_count", "inbound_packet_count"],
    "totallengthoffwdpackets": ["forward_packet_bytes", "fwd_packet_bytes", "total_forward_bytes"],
    "totallengthofbwdpackets": ["backward_packet_bytes", "bwd_packet_bytes", "total_backward_bytes"],
    "flowbytespersec": ["flow_bytes_per_second", "throughput_bytes_per_second", "bytes_per_second"],
    "flowbytess": ["flow_bytes_per_second", "throughput_bytes_per_second", "bytes_per_second"],
    "flowpacketspers": ["flow_packets_per_second", "packets_per_second"],
    "flowpacketss": ["flow_packets_per_second", "packets_per_second"],
    "fwdpacketss": ["forward_packets_per_second"],
    "bwdpacketss": ["backward_packets_per_second"],
    "fwdpacketlengthmax": ["forward_packet_length_max", "fwd_packet_max_length"],
    "fwdpacketlengthmin": ["forward_packet_length_min", "fwd_packet_min_length"],
    "fwdpacketlengthmean": ["forward_packet_length_mean", "fwd_packet_mean_length"],
    "fwdpacketlengthstd": ["forward_packet_length_std", "fwd_packet_std_length"],
    "bwdpacketlengthmax": ["backward_packet_length_max", "bwd_packet_max_length"],
    "bwdpacketlengthmin": ["backward_packet_length_min", "bwd_packet_min_length"],
    "bwdpacketlengthmean": ["backward_packet_length_mean", "bwd_packet_mean_length"],
    "bwdpacketlengthstd": ["backward_packet_length_std", "bwd_packet_std_length"],
    "flowiatmean": ["flow_inter_arrival_mean", "flow_iat_average"],
    "flowiatstd": ["flow_inter_arrival_std", "flow_iat_deviation"],
    "flowiatmax": ["flow_inter_arrival_max"],
    "flowiatmin": ["flow_inter_arrival_min"],
    "fwdpacketspersec": ["forward_packets_per_second"],
    "bwdpacketspersec": ["backward_packets_per_second"],
    "synflagcount": ["syn_flag_count", "syn_flags"],
    "ackflagcount": ["ack_flag_count", "ack_flags"],
    "finflagcount": ["fin_flag_count", "fin_flags"],
    "rstflagcount": ["rst_flag_count", "reset_flag_count"],
    "pshflagcount": ["psh_flag_count", "push_flag_count"],
    "urgflagcount": ["urg_flag_count", "urgent_flag_count"],

    # UNSW-NB15-style directional and connection features.
    "srcip": ["source_ip", "source_address", "src_address"],
    "sport": ["source_port", "src_port_number"],
    "dstip": ["destination_ip", "destination_address", "dst_address"],
    "dsport": ["destination_port", "dest_port", "dst_port_number"],
    "proto": ["protocol_name", "network_protocol_name"],
    "state": ["connection_state", "tcp_state"],
    "dur": ["session_duration", "duration_seconds"],
    "spkts": ["source_packet_count", "packets_sent", "outbound_packets"],
    "dpkts": ["destination_packet_count", "packets_received", "inbound_packets"],
    "sbytes": ["source_bytes", "outbound_bytes", "bytes_sent"],
    "dbytes": ["destination_bytes", "inbound_bytes", "bytes_received"],
    "sttl": ["source_ttl", "src_ttl"],
    "dttl": ["destination_ttl", "dst_ttl"],
    "sloss": ["source_packet_loss", "src_loss"],
    "dloss": ["destination_packet_loss", "dst_loss"],
    "sload": ["source_load", "src_load", "source_bits_per_second"],
    "dload": ["destination_load", "dst_load", "destination_bits_per_second"],
    "sjit": ["source_jitter", "src_jitter"],
    "djit": ["destination_jitter", "dst_jitter"],
    "sintpkt": ["source_inter_packet_time", "source_iat"],
    "dintpkt": ["destination_inter_packet_time", "destination_iat"],
    "tcprtt": ["tcp_round_trip_time", "tcp_rtt"],
    "synack": ["syn_ack_time", "syn_to_ack_time"],
    "ackdat": ["ack_data_time", "ack_to_data_time"],
    "ctstatettl": ["state_ttl_count"],
    "ctsrvsrc": ["service_source_count", "source_service_count"],
    "ctsrvdst": ["service_destination_count", "destination_service_count"],
}


def _universal_feature_key(value):
    return re.sub(r"[^a-z0-9]+", "", str(value).strip().lower())


def _universal_column_profile(series):
    non_null = series.dropna()
    sample = non_null.head(5000)
    sample_text = sample.astype(str).str.strip()
    numeric_sample = pd.to_numeric(sample, errors="coerce")
    numeric_ratio = float(numeric_sample.notna().mean()) if len(sample) else 0.0
    name = str(series.name).lower()
    datetime_like = bool(re.search(r"time|date|stamp|datetime", name))
    if not datetime_like and len(sample):
        date_pattern_ratio = float(sample_text.str.contains(
            r"(?:\d{4}[-/]\d{1,2}[-/]\d{1,2})|(?:\d{1,2}[-/]\d{1,2}[-/]\d{2,4})|(?:T\d{2}:\d{2})|(?:\d{2}:\d{2}:\d{2})",
            regex=True,
        ).mean())
        if date_pattern_ratio >= 0.5:
            try:
                parsed_dates = pd.to_datetime(sample_text, errors="coerce", utc=True)
                datetime_like = float(parsed_dates.notna().mean()) >= 0.85
            except Exception:
                datetime_like = False
    if pd.api.types.is_bool_dtype(series.dtype):
        value_kind = "boolean"
    elif pd.api.types.is_numeric_dtype(series.dtype) or numeric_ratio >= 0.99:
        value_kind = "numeric"
    elif datetime_like:
        value_kind = "datetime"
    else:
        value_kind = "categorical"

    try:
        unique_count = int(series.nunique(dropna=True))
    except Exception:
        unique_count = int(sample_text.nunique())
    non_null_count = int(series.notna().sum())
    missing_count = int(series.isna().sum())
    missing_pct = (100.0 * missing_count / len(series)) if len(series) else 0.0
    unique_ratio = unique_count / max(non_null_count, 1)
    identifier_like = bool(
        re.search(r"(^|[^a-z])(id|uuid|guid|hash|token)([^a-z]|$)", name)
        or (value_kind == "categorical" and non_null_count >= 10 and unique_ratio >= 0.98)
    )
    numeric_stats = {}
    if value_kind == "numeric":
        numbers = pd.to_numeric(series, errors="coerce").replace([np.inf, -np.inf], np.nan).dropna()
        if not numbers.empty:
            numeric_stats = {
                "min": float(numbers.min()), "max": float(numbers.max()),
                "mean": float(numbers.mean()), "std": float(numbers.std(ddof=0)),
                "median": float(numbers.median()),
            }
    examples = []
    for value in sample.head(4).tolist():
        try:
            if pd.isna(value):
                continue
        except Exception:
            pass
        examples.append(str(value)[:100])
    return {
        "column": str(series.name), "data_type": str(series.dtype),
        "value_kind": value_kind, "numeric_like": value_kind == "numeric",
        "datetime_like": value_kind == "datetime", "identifier_like": identifier_like,
        "unique_count": unique_count, "missing_count": missing_count,
        "missing_pct": round(float(missing_pct), 2), "sample_values": examples,
        **numeric_stats,
    }


def _universal_expected_type(column, encoder):
    if column in getattr(encoder, "num_cols", []):
        return "numeric"
    if column in getattr(encoder, "cat_cols", []):
        return "categorical"
    return "unknown"


def _universal_map_features(uploaded_columns, expected_columns, encoder, profiles):
    """Build one-to-one column suggestions for a single model schema.

    Exact/normalized names and curated aliases can be adapted after the operator
    confirms aliases. Fuzzy text matches are display-only and never inference-safe.
    """
    profile_by_column = {item["column"]: item for item in profiles}
    uploaded_by_key = {}
    for column in uploaded_columns:
        uploaded_by_key.setdefault(_universal_feature_key(column), []).append(column)

    mappings = []
    used_columns = set()
    counts = {"exact": 0, "normalized": 0, "alias_suggestion": 0, "fuzzy_suggestion": 0, "missing": 0}

    for expected in expected_columns:
        expected = str(expected)
        expected_key = _universal_feature_key(expected)
        expected_type = _universal_expected_type(expected, encoder)
        source = None
        status = "missing"
        reason = "No matching company column was found."
        review_required = True
        suggestion_score = None
        alternatives = []
        ambiguous = False

        available_columns = [column for column in uploaded_columns if column not in used_columns]
        if expected in available_columns:
            source = expected
            status = "exact"
            reason = "The company column name exactly matches the trained feature name."
            review_required = False
        else:
            normalized_candidates = [
                column for column in available_columns
                if _universal_feature_key(column) == expected_key
            ]
            if normalized_candidates:
                source = normalized_candidates[0]
                alternatives = normalized_candidates[1:]
                status = "normalized"
                reason = "Names match after case and punctuation normalization."
                review_required = source != expected
            else:
                alias_group = None
                for canonical_key, alias_names in UNIVERSAL_FEATURE_ALIAS_GROUPS.items():
                    group_keys = {_universal_feature_key(canonical_key)}
                    group_keys.update(_universal_feature_key(alias) for alias in alias_names)
                    if expected_key in group_keys:
                        alias_group = group_keys
                        break
                alias_candidates = [
                    column for column in available_columns
                    if alias_group and _universal_feature_key(column) in alias_group
                    and _universal_feature_key(column) != expected_key
                ]
                if alias_candidates:
                    source = alias_candidates[0]
                    alternatives = alias_candidates[1:4]
                    ambiguous = len(alias_candidates) > 1
                    status = "alias_suggestion"
                    reason = (
                        "A curated feature alias was found. Confirm semantic meaning, direction and units."
                        if not ambiguous else
                        "Multiple possible alias columns exist. Resolve the ambiguity before inference."
                    )
                    review_required = True
                else:
                    scored = []
                    for column in available_columns:
                        score = SequenceMatcher(None, expected_key, _universal_feature_key(column)).ratio()
                        if score >= 0.90:
                            scored.append((score, column))
                    scored.sort(key=lambda item: item[0], reverse=True)
                    if scored:
                        suggestion_score, source = scored[0]
                        alternatives = [column for _, column in scored[1:4]]
                        status = "fuzzy_suggestion"
                        ambiguous = len(scored) > 1 and scored[1][0] >= suggestion_score - 0.02
                        reason = "Text similarity only; this is not a semantic mapping and cannot be used for inference."
                        review_required = True

        if source and status != "fuzzy_suggestion":
            used_columns.add(source)
        if source:
            counts[status] += 1
        else:
            counts["missing"] += 1

        observed = profile_by_column.get(source) if source else None
        type_status = "not_checked"
        if observed is not None:
            observed_kind = observed.get("value_kind")
            if expected_type == "numeric":
                type_status = "compatible" if observed_kind == "numeric" else "mismatch"
            elif expected_type == "categorical":
                if observed_kind in {"categorical", "boolean"}:
                    type_status = "compatible"
                elif observed_kind == "numeric":
                    type_status = "review"
                else:
                    type_status = "mismatch"
            if type_status in {"mismatch", "review"}:
                review_required = True

        inference_safe = bool(
            source
            and not ambiguous
            and status in {"exact", "normalized", "alias_suggestion"}
            and type_status == "compatible"
        )
        mappings.append({
            "expected_feature": expected,
            "expected_type": expected_type,
            "source_column": source,
            "alternative_columns": alternatives[:3],
            "observed_type": observed.get("value_kind") if observed else None,
            "source_data_type": observed.get("data_type") if observed else None,
            "type_status": type_status,
            "match_status": status,
            "review_required": review_required,
            "ambiguous": ambiguous,
            "inference_safe": inference_safe,
            "lexical_similarity": round(float(suggestion_score), 3) if suggestion_score is not None else None,
            "reason": reason,
        })

    unmatched = [item for item in profiles if item["column"] not in used_columns]
    return mappings, unmatched, counts


def _universal_dataset_label(dataset_name):
    return {
        "nsl_kdd": "NSL-KDD",
        "cicids2017": "CICIDS2017",
        "unsw_nb15": "UNSW-NB15",
    }.get(dataset_name, dataset_name)


def _universal_analyze_dataset(raw, dataset_name):
    """Compare a raw company CSV with one saved fitted encoder schema."""
    artifacts = load_artifacts(dataset_name)
    label_column = find_label_column(raw)
    feature_frame = raw.drop(columns=[label_column]) if label_column is not None else raw.copy()
    expected = required_columns(artifacts)
    profiles = [_universal_column_profile(feature_frame[column]) for column in feature_frame.columns]
    mappings, unmatched, counts = _universal_map_features(
        [str(column) for column in feature_frame.columns], expected, artifacts["enc"], profiles
    )

    expected_count = len(expected)
    direct_count = counts["exact"] + counts["normalized"]
    alias_count = counts["alias_suggestion"]
    fuzzy_count = counts["fuzzy_suggestion"]
    potential_count = direct_count + alias_count + fuzzy_count
    safe_count = sum(1 for item in mappings if item.get("inference_safe"))
    missing_count = counts["missing"]
    type_mismatch_count = sum(item.get("type_status") == "mismatch" for item in mappings)
    type_review_count = sum(item.get("type_status") == "review" for item in mappings)
    ambiguous_count = sum(bool(item.get("ambiguous")) for item in mappings)

    direct_coverage = 100.0 * direct_count / expected_count if expected_count else 0.0
    safe_coverage = 100.0 * safe_count / expected_count if expected_count else 0.0
    potential_coverage = 100.0 * potential_count / expected_count if expected_count else 0.0
    ranking_score = (
        100.0 * (direct_count + 0.92 * alias_count + 0.25 * fuzzy_count) / expected_count
        if expected_count else 0.0
    )
    inference_ready = bool(
        expected_count > 0
        and missing_count == 0
        and type_mismatch_count == 0
        and type_review_count == 0
        and ambiguous_count == 0
        and safe_count == expected_count
    )

    if inference_ready and alias_count:
        status = "adapter_ready"
        explanation = "All required inputs have one-to-one name or curated-alias matches and compatible value types. Confirm the alias meanings and units before running the saved model."
    elif inference_ready:
        status = "direct_schema_match"
        explanation = "All required model inputs are present with compatible value types. The saved preprocessing pipeline can be used."
    elif type_mismatch_count or type_review_count or ambiguous_count:
        status = "type_or_mapping_review"
        explanation = "Potential matches exist, but one or more fields have incompatible types or ambiguous mappings. Resolve these before inference."
    elif potential_count:
        status = "partially_compatible"
        explanation = "This is the closest schema candidate so far, but required model inputs are still missing or only fuzzy name suggestions exist."
    else:
        status = "incompatible"
        explanation = "No reliable mapping was found. The file may belong to a different security data domain."

    blocking_reasons = []
    if missing_count:
        blocking_reasons.append(f"{missing_count} required model features are missing or have no curated mapping.")
    if type_mismatch_count:
        blocking_reasons.append(f"{type_mismatch_count} mapped features have incompatible value types.")
    if type_review_count:
        blocking_reasons.append(f"{type_review_count} mapped categorical features need type review.")
    if ambiguous_count:
        blocking_reasons.append(f"{ambiguous_count} mappings are ambiguous.")
    if fuzzy_count:
        blocking_reasons.append(f"{fuzzy_count} fuzzy suggestions are not eligible for inference.")

    return {
        "dataset": dataset_name,
        "dataset_label": _universal_dataset_label(dataset_name),
        "expected_feature_count": int(expected_count),
        "feature_mappings": mappings,
        "unmatched_company_columns": unmatched,
        "inference_ready": inference_ready,
        "requires_alias_confirmation": bool(alias_count),
        "blocking_reasons": blocking_reasons,
        "summary": {
            "uploaded_feature_count": int(len(feature_frame.columns)),
            "expected_feature_count": int(expected_count),
            "exact_matches": int(counts["exact"]),
            "normalized_matches": int(counts["normalized"]),
            "alias_suggestions": int(alias_count),
            "fuzzy_suggestions": int(fuzzy_count),
            "verified_mappings": int(safe_count),
            "missing_features": int(missing_count),
            "type_mismatches": int(type_mismatch_count),
            "type_reviews": int(type_review_count),
            "ambiguous_mappings": int(ambiguous_count),
            "unmatched_company_columns": int(len(unmatched)),
            "direct_coverage_pct": round(direct_coverage, 2),
            "verified_coverage_pct": round(safe_coverage, 2),
            "potential_coverage_pct": round(potential_coverage, 2),
            "ranking_score": round(ranking_score, 2),
            "compatibility_status": status,
            "inference_ready": inference_ready,
            "explanation": explanation,
        },
    }

# -----------------------------------------------------------------------------
# API endpoints
# -----------------------------------------------------------------------------
@app.get("/")
def root():
    return {"service": "AI-SIEM API", "version": "4.1", "docs": "/docs", "health": "/health"}


@app.get("/health")
def health():
    return {"status": "ok", "service": "AI-SIEM API", "version": "4.1"}


@app.get("/capabilities")
def capabilities():
    return {
        "datasets": [item.value for item in DatasetEnum],
        "models": [item.value for item in ModelEnum],
        "max_upload_mb": MAX_UPLOAD_MB, "max_rows": MAX_ROWS,
        "compare_max_rows": COMPARE_MAX_ROWS, "model_loading": "lazy",
        "database_path_configured": True,
        "universal_csv_intelligence": True,
        "universal_inspect_endpoint": "/universal-inspect",
        "universal_predict_endpoint": "/universal-predict",
        "universal_schema_comparison": [item.value for item in DatasetEnum],
    }


@app.get("/schema/{dataset}")
def schema(dataset: DatasetEnum):
    try:
        artifacts = load_artifacts(dataset.value)
        return {
            "dataset": dataset.value,
            "required_columns": required_columns(artifacts),
            "optional_columns": ["label", "class", "target"],
        }
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"No saved preprocessing artifacts found for {dataset.value}.")
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Could not load dataset schema: {exc}")


@app.post("/inspect")
def inspect_dataset(dataset: DatasetEnum = Form(...), file: UploadFile = File(...)):
    try:
        raw, size_bytes = read_raw_csv(file, MAX_ROWS)
        artifacts = load_artifacts(dataset.value)
        label_col = find_label_column(raw)
        feature_frame = raw.drop(columns=[label_col]) if label_col else raw
        missing_required = [column for column in required_columns(artifacts) if column not in raw.columns]
        numeric_cols = feature_frame.select_dtypes(include=[np.number]).columns.tolist()
        categorical_cols = [column for column in feature_frame.columns if column not in numeric_cols]
        missing_cells = int(feature_frame.isna().sum().sum())
        if numeric_cols:
            missing_cells += int(np.isinf(feature_frame[numeric_cols].to_numpy(dtype=float, copy=True)).sum())
        preview_source = raw.head(8)
        preview = preview_source.astype(object).where(pd.notna(preview_source), None).to_dict(orient="records")
        return {
            "dataset": dataset.value, "filename": file.filename or "uploaded.csv",
            "size_bytes": int(size_bytes), "total_records": int(len(raw)),
            "total_columns": int(len(raw.columns)), "feature_columns": int(len(feature_frame.columns)),
            "numeric_features": int(len(numeric_cols)), "categorical_features": int(len(categorical_cols)),
            "missing_cells": missing_cells, "duplicate_rows": int(raw.duplicated().sum()),
            "label_column": str(label_col) if label_col is not None else None,
            "drift": compare_dataset_profile(dataset.value, feature_frame),
            "schema_valid": len(missing_required) == 0,
            "missing_required_columns": missing_required[:30],
            "preview_columns": [str(column) for column in raw.columns], "preview_rows": preview,
        }
    except InputError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Dataset inspection failed: {exc}")


@app.post("/universal-inspect")
def universal_inspect_dataset(
    file: UploadFile = File(...),
    dataset: Optional[DatasetEnum] = Form(None),
):
    """Compare a company CSV with all three saved dataset schemas.

    Supplying `dataset` keeps backward compatibility for one-schema inspection.
    Omitting it compares NSL-KDD, CICIDS2017 and UNSW-NB15 in one request.
    This endpoint does not run inference.
    """
    try:
        raw, size_bytes = read_raw_csv(file, MAX_ROWS)
        candidates = [dataset.value] if dataset else [item.value for item in DatasetEnum]
        comparisons = []
        errors = []
        for dataset_name in candidates:
            try:
                item = _universal_analyze_dataset(raw, dataset_name)
                comparisons.append(item)
            except Exception as exc:
                print(f"[universal-inspect] schema {dataset_name} unavailable: {type(exc).__name__}: {exc}", flush=True)
                errors.append({
                    "dataset": dataset_name,
                    "dataset_label": _universal_dataset_label(dataset_name),
                    "available": False,
                    "error": f"Could not load this dataset's saved schema: {type(exc).__name__}.",
                    "summary": {"compatibility_status": "unavailable"},
                    "feature_mappings": [],
                    "unmatched_company_columns": [],
                    "inference_ready": False,
                })
        comparisons.extend(errors)
        available = [item for item in comparisons if item.get("available", True) and item.get("summary", {}).get("expected_feature_count", 0) > 0]
        if not available:
            raise HTTPException(
                status_code=503,
                detail="No saved dataset schemas could be loaded. Check the model artifact files or Hugging Face repository configuration.",
            )

        available.sort(
            key=lambda item: (
                bool(item.get("inference_ready")),
                float(item.get("summary", {}).get("ranking_score", 0.0)),
                float(item.get("summary", {}).get("verified_coverage_pct", 0.0)),
                -int(item.get("summary", {}).get("type_mismatches", 0)),
                -int(item.get("summary", {}).get("missing_features", 0)),
            ),
            reverse=True,
        )
        best = available[0]
        for item in comparisons:
            item["is_recommended"] = item.get("dataset") == best.get("dataset")
        return {
            "mode": "all_dataset_schema_comparison" if dataset is None else "single_dataset_schema_comparison",
            "filename": file.filename or "company-upload.csv",
            "size_bytes": int(size_bytes),
            "total_records": int(len(raw)),
            "label_column": str(find_label_column(raw)) if find_label_column(raw) is not None else None,
            "best_match": {
                "dataset": best["dataset"],
                "dataset_label": best["dataset_label"],
                "ranking_score": best["summary"]["ranking_score"],
                "potential_coverage_pct": best["summary"]["potential_coverage_pct"],
                "verified_coverage_pct": best["summary"]["verified_coverage_pct"],
                "inference_ready": bool(best["inference_ready"]),
                "requires_alias_confirmation": bool(best["requires_alias_confirmation"]),
                "explanation": best["summary"]["explanation"],
            },
            "comparisons": comparisons,
            "notes": [
                "The compatibility ranking compares schema names and observed value types; it is not an accuracy score.",
                "Curated aliases are candidate mappings and must be checked for semantic meaning, units and direction.",
                "Fuzzy text matches are never used for inference.",
                "No model is run during this comparison. Inference uses the original fitted preprocessing artifacts only after all required fields validate.",
            ],
        }
    except InputError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except HTTPException:
        raise
    except Exception as exc:
        print(f"[universal-inspect] failed: {type(exc).__name__}: {exc}", flush=True)
        raise HTTPException(status_code=500, detail=f"Universal CSV comparison failed: {exc}")


@app.post("/universal-predict")
def universal_predict(
    dataset: DatasetEnum = Form(...),
    model_type: ModelEnum = Form(...),
    confirm_aliases: bool = Form(False),
    file: UploadFile = File(...),
):
    """Run the existing trained pipeline after validating a company CSV adapter.

    The user must confirm curated alias mappings. Missing, ambiguous, fuzzy-only,
    or type-incompatible inputs are rejected; no synthetic feature values are added.
    """
    try:
        raw, _ = read_raw_csv(file, MAX_ROWS)
        analysis = _universal_analyze_dataset(raw, dataset.value)
        summary_check = analysis["summary"]
        if not analysis["inference_ready"]:
            reasons = analysis.get("blocking_reasons") or ["The company CSV does not satisfy the selected model schema."]
            raise HTTPException(status_code=422, detail="Cannot run model inference: " + " ".join(reasons))
        if analysis.get("requires_alias_confirmation") and not confirm_aliases:
            raise HTTPException(
                status_code=422,
                detail="This dataset uses curated alias mappings. Review the mapping table and set confirm_aliases=true before inference.",
            )

        with SCAN_LOCK:
            started = time.time()
            artifacts = load_artifacts(dataset.value)
            label_column = find_label_column(raw)
            company_features = raw.drop(columns=[label_column]) if label_column is not None else raw.copy()
            adapted = pd.DataFrame(index=company_features.index)
            for mapping in analysis["feature_mappings"]:
                source = mapping["source_column"]
                expected = mapping["expected_feature"]
                if not source or source not in company_features.columns or not mapping.get("inference_safe"):
                    raise HTTPException(status_code=422, detail=f"Feature mapping for {expected!r} is not safe for inference.")
                values = company_features[source]
                if mapping["expected_type"] == "numeric":
                    converted = pd.to_numeric(values, errors="coerce")
                    invalid = values.notna() & converted.isna()
                    if bool(invalid.any()):
                        raise HTTPException(status_code=422, detail=f"Company column {source!r} contains non-numeric values for model feature {expected!r}.")
                    adapted[expected] = converted
                else:
                    adapted[expected] = values

            # Exact expected column order is constructed from the saved encoder schema.
            expected_order = required_columns(artifacts)
            if list(adapted.columns) != expected_order:
                adapted = adapted.reindex(columns=expected_order)
            model_features = clean_dataframe(adapted)
            original = raw.copy()

            predictions, scores, similarities, unusual_events, score_kind = scan_in_chunks(
                model_features, artifacts, dataset.value, model_type.value
            )
            predicted_labels = ["normal" if int(value) == 0 else "attack" for value in predictions]
            total_records = len(predicted_labels)
            threat_indices = np.flatnonzero(predictions == 1)
            threat_count = int(len(threat_indices))
            normal_count = total_records - threat_count
            original_with_predictions = original.copy()
            original_with_predictions["predicted_status"] = predicted_labels

            keep = threat_indices
            if MAX_THREAT_ROWS and len(threat_indices) > MAX_THREAT_ROWS:
                chosen = np.argsort(-scores[threat_indices])[:MAX_THREAT_ROWS]
                keep = np.sort(threat_indices[chosen])
            threat_frame = original_with_predictions.iloc[keep].astype(object)
            threat_frame = threat_frame.where(pd.notna(threat_frame), None)
            threat_records = threat_frame.to_dict(orient="records")
            correlations = build_alert_correlations(original, threat_indices)
            threat_meta = build_threat_meta(keep, scores, similarities, unusual_events, correlations)
            elapsed = round(time.time() - started, 3)
            metrics = compute_metrics(original, predictions, scores)
            drift = compare_dataset_profile(dataset.value, model_features)
            summary = {
                "total_records": int(total_records),
                "normal_traffic": int(normal_count),
                "detected_threats": int(threat_count),
                "threat_rate": round(100.0 * threat_count / total_records, 3) if total_records else 0.0,
                "severity_counts": severity_counts(scores[threat_indices]),
                "threats_returned": int(len(threat_records)),
                "threats_truncated": len(threat_records) < threat_count,
                "dataset": dataset.value,
                "model_type": model_type.value,
                "elapsed_seconds": elapsed,
                "score_kind": score_kind,
                "score_note": "Displayed model scores are not guaranteed to be calibrated probabilities.",
                "chunks_processed": int(math.ceil(total_records / CHUNK_ROWS)),
                "drift": drift,
                "company_csv_adapter": True,
            }
            scan_id, alert_ids = save_scan_and_alerts(
                dataset.value, model_type.value, file.filename or "company-upload.csv",
                summary, metrics, threat_records, threat_meta,
            )
            for item, alert_id in zip(threat_meta, alert_ids):
                item["alert_id"] = alert_id
                item["status"] = "new"

            adapter_info = {
                "dataset": dataset.value,
                "dataset_label": _universal_dataset_label(dataset.value),
                "model_type": model_type.value,
                "mapped_feature_count": int(len(analysis["feature_mappings"])),
                "alias_mappings_confirmed": bool(confirm_aliases),
                "mapping_counts": {
                    "exact": summary_check["exact_matches"],
                    "normalized": summary_check["normalized_matches"],
                    "aliases": summary_check["alias_suggestions"],
                },
                "unused_company_columns": int(len(analysis["unmatched_company_columns"])),
            }
            payload = {
                "scan_id": scan_id,
                "summary": summary,
                "threat_details": threat_records,
                "threat_meta": threat_meta,
                "metrics": metrics,
                "all_predictions": predicted_labels,
                "all_scores": np.round(scores.astype(float), 6).tolist(),
                "adapter": adapter_info,
            }
            return make_response(payload, "universal-predict")
    except InputError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except HTTPException:
        raise
    except Exception as exc:
        print(f"[universal-predict] failed: {type(exc).__name__}: {exc}", flush=True)
        raise HTTPException(status_code=500, detail=f"Universal company scan failed: {exc}")


@app.post("/predict")
def predict(dataset: DatasetEnum = Form(...), model_type: ModelEnum = Form(...), file: UploadFile = File(...)):
    try:
        with SCAN_LOCK:
            started = time.time()
            dataset_name = dataset.value
            original, features, artifacts = read_and_prepare(file, dataset_name)
            predictions, scores, similarities, unusual_events, score_kind = scan_in_chunks(
                features, artifacts, dataset_name, model_type.value
            )
            predicted_labels = ["normal" if int(value) == 0 else "attack" for value in predictions]
            total_records = len(predicted_labels)
            threat_count = int(predictions.sum())
            normal_count = total_records - threat_count
            original_with_predictions = original.copy()
            original_with_predictions["predicted_status"] = predicted_labels
            threat_indices = np.flatnonzero(predictions == 1)
            keep = threat_indices
            if MAX_THREAT_ROWS and len(threat_indices) > MAX_THREAT_ROWS:
                selected = np.argsort(-scores[threat_indices])[:MAX_THREAT_ROWS]
                keep = np.sort(threat_indices[selected])
            threat_frame = original_with_predictions.iloc[keep].astype(object)
            threat_frame = threat_frame.where(pd.notna(threat_frame), None)
            threat_records = threat_frame.to_dict(orient="records")
            correlations = build_alert_correlations(original, threat_indices)
            threat_meta = build_threat_meta(keep, scores, similarities, unusual_events, correlations)
            elapsed = round(time.time() - started, 3)
            metrics = compute_metrics(original_with_predictions, predictions, scores)
            drift = compare_dataset_profile(dataset_name, features)
            summary = {
                "total_records": int(total_records), "normal_traffic": int(normal_count),
                "detected_threats": int(threat_count),
                "threat_rate": round(100.0 * threat_count / total_records, 3) if total_records else 0.0,
                "severity_counts": severity_counts(scores[threat_indices]),
                "threats_returned": int(len(threat_records)),
                "threats_truncated": len(threat_records) < threat_count,
                "dataset": dataset_name, "model_type": model_type.value,
                "elapsed_seconds": elapsed, "score_kind": score_kind,
                "score_note": "Displayed model scores are not guaranteed to be calibrated probabilities.",
                "chunk_rows": int(CHUNK_ROWS), "chunks_processed": int(math.ceil(total_records / CHUNK_ROWS)),
                "drift": drift,
            }
            scan_id, alert_ids = save_scan_and_alerts(
                dataset_name, model_type.value, file.filename or "uploaded.csv",
                summary, metrics, threat_records, threat_meta,
            )
            for item, alert_id in zip(threat_meta, alert_ids):
                item["alert_id"] = alert_id
                item["status"] = "new"
            save_dataset_profile(dataset_name, features)
            payload = {
                "scan_id": scan_id, "summary": summary,
                "threat_details": threat_records, "threat_meta": threat_meta,
                "metrics": metrics, "all_predictions": predicted_labels,
                "all_scores": np.round(scores.astype(float), 6).tolist(),
            }
            return make_response(payload, "predict")
    except InputError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except HTTPException:
        raise
    except Exception as exc:
        print(f"[predict] failed: {type(exc).__name__}: {exc}", flush=True)
        raise HTTPException(status_code=500, detail=f"Prediction failed: {exc}")


@app.post("/compare")
def compare(dataset: DatasetEnum = Form(...), file: UploadFile = File(...)):
    try:
        with SCAN_LOCK:
            dataset_name = dataset.value
            original, features, artifacts = read_and_prepare(file, dataset_name, COMPARE_MAX_ROWS)
            batches = [
                preprocess(features.iloc[start:start + CHUNK_ROWS], artifacts)[0]
                for start in range(0, len(features), CHUNK_ROWS)
            ]
            X_scaled = np.vstack(batches)
            total = len(original)
            model_rows = []
            predictions_by_model = {}
            for model in ModelEnum:
                model_started = time.time()
                try:
                    model_predictions, model_scores, score_kind = run_model(
                        dataset_name, model.value, X_scaled, artifacts["meta"], want_scores=True
                    )
                    model_predictions = np.asarray(model_predictions).astype(int).reshape(-1)
                    model_scores = np.asarray(model_scores, dtype=float).reshape(-1)
                    if len(model_predictions) != total:
                        raise ValueError(f"Model returned {len(model_predictions)} predictions for {total} records.")
                    predictions_by_model[model.value] = model_predictions
                    threat_count = int(model_predictions.sum())
                    metrics = compute_metrics(original, model_predictions, model_scores)
                    result_row = {
                        "model": model.value, "status": "ok", "threats": threat_count,
                        "normal": total - threat_count,
                        "threat_rate": round(100.0 * threat_count / total, 3) if total else 0.0,
                        "seconds": round(time.time() - model_started, 3), "score_kind": score_kind,
                    }
                    if metrics:
                        result_row["metrics"] = metrics
                    model_rows.append(result_row)
                except Exception as exc:
                    model_rows.append({"model": model.value, "status": "error", "detail": str(exc)})

            successful_models = list(predictions_by_model.keys())
            successful_count = len(successful_models)
            consensus = None
            agreement = None
            review_records, confirmed_threat_records = [], []
            majority_threat_records, threat_records, normal_records = [], [], []
            if successful_count >= 2:
                stacked = np.vstack([predictions_by_model[name] for name in successful_models])
                attack_votes = stacked.sum(axis=0)
                normal_votes = successful_count - attack_votes
                ties = attack_votes == normal_votes
                decisive_mask = ~ties
                majority_predictions = (attack_votes > normal_votes).astype(int)
                agreement_per_row = np.maximum(attack_votes, normal_votes) / successful_count
                consensus_scores = attack_votes / successful_count
                consensus_metrics = compute_metrics(original, majority_predictions, consensus_scores, row_mask=decisive_mask)
                label_column = find_label_column(original)

                def build_voted_record(index, decision):
                    row_values = original.iloc[int(index)].to_dict()
                    actual_label = row_values.pop(label_column, None) if label_column is not None else None
                    attack_models = [name for name in successful_models if int(predictions_by_model[name][index]) == 1]
                    normal_models = [name for name in successful_models if name not in attack_models]
                    return {
                        "row": int(index) + 1, "decision": decision,
                        "attack_votes": int(attack_votes[index]), "normal_votes": int(normal_votes[index]),
                        "models_compared": int(successful_count),
                        "agreement_pct": round(float(agreement_per_row[index] * 100), 2),
                        "models_voting_attack": attack_models, "models_voting_normal": normal_models,
                        "model_votes": {name: ("Attack" if name in attack_models else "Normal") for name in successful_models},
                        "actual_label": actual_label, "record": row_values,
                    }

                unanimous_indices = np.flatnonzero(attack_votes == successful_count)
                majority_indices = np.flatnonzero((attack_votes > normal_votes) & (attack_votes < successful_count))
                attack_majority_indices = np.flatnonzero(attack_votes > normal_votes)
                attack_majority_indices = sorted(attack_majority_indices, key=lambda i: (-int(attack_votes[i]), int(i)))
                threat_records = [build_voted_record(i, "unanimous_attack" if attack_votes[i] == successful_count else "majority_attack") for i in attack_majority_indices[:MAX_CONSENSUS_PREVIEW]]
                confirmed_threat_records = [build_voted_record(i, "unanimous_attack") for i in unanimous_indices[:MAX_CONSENSUS_PREVIEW]]
                tie_indices = np.flatnonzero(ties)
                review_records = [build_voted_record(i, "review") for i in tie_indices[:MAX_CONSENSUS_PREVIEW]]
                normal_majority_indices = np.flatnonzero(normal_votes > attack_votes)
                normal_majority_indices = sorted(normal_majority_indices, key=lambda i: (-int(normal_votes[i]), int(i)))
                normal_records = [build_voted_record(i, "unanimous_normal" if normal_votes[i] == successful_count else "normal_majority") for i in normal_majority_indices[:MAX_CONSENSUS_PREVIEW]]
                majority_only_indices = np.flatnonzero((attack_votes > normal_votes) & (attack_votes < successful_count))
                majority_threat_records = [build_voted_record(i, "majority_attack") for i in majority_only_indices[:MAX_CONSENSUS_PREVIEW]]
                agreement = {
                    "models_compared": int(successful_count),
                    "unanimous_threat": int((attack_votes == successful_count).sum()),
                    "unanimous_normal": int((normal_votes == successful_count).sum()),
                    "split": int(((attack_votes > 0) & (normal_votes > 0)).sum()),
                    "average_majority_agreement_pct": round(float(agreement_per_row.mean() * 100), 2) if total else 0.0,
                }
                for model_row in model_rows:
                    if model_row.get("status") == "ok":
                        model_prediction = predictions_by_model[model_row["model"]]
                        same = model_prediction[decisive_mask] == majority_predictions[decisive_mask]
                        model_row["agrees_with_majority"] = round(100.0 * float(same.mean()), 2) if len(same) else None
                consensus = {
                    "models_compared": int(successful_count), "successful_models": successful_models,
                    "total_records": int(total), "threats": int((majority_predictions == 1).sum()),
                    "normal": int(((majority_predictions == 0) & decisive_mask).sum()),
                    "unanimous_threats": int(len(unanimous_indices)),
                    "majority_only_threats": int(len(majority_indices)),
                    "unanimous_normal": int((normal_votes == successful_count).sum()),
                    "tie_records": int(ties.sum()), "records_requiring_review": int(ties.sum()),
                    "attack_majority_records": int((attack_votes > normal_votes).sum()),
                    "normal_majority_records": int((normal_votes > attack_votes).sum()),
                    "average_majority_agreement_pct": agreement["average_majority_agreement_pct"],
                    "record_preview_limit": int(MAX_CONSENSUS_PREVIEW),
                    "confirmed_records_returned": int(len(confirmed_threat_records)),
                    "majority_records_returned": int(len(majority_threat_records)),
                    "review_records_returned": int(len(review_records)),
                    "normal_records_returned": int(len(normal_records)),
                    "threat_records_returned": int(len(threat_records)),
                    "tie_policy": "Tied votes are marked for review, not silently classified as normal.",
                    "unanimous_definition": "Every model that successfully ran voted Attack for this CSV row.",
                    "important_note": "Unanimous model agreement is a strong consensus signal, not proof of ground-truth malicious activity.",
                    "metrics_excluding_ties": consensus_metrics,
                }

            payload = {
                "dataset": dataset_name, "file": file.filename or "uploaded.csv",
                "total_records": int(total), "models": model_rows,
                "agreement": agreement, "consensus": consensus,
                "confirmed_threat_records": confirmed_threat_records,
                "majority_threat_records": majority_threat_records,
                "review_records": review_records, "threat_records": threat_records,
                "normal_records": normal_records,
            }
            return make_response(payload, "compare")
    except InputError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except HTTPException:
        raise
    except Exception as exc:
        print(f"[compare] failed: {type(exc).__name__}: {exc}", flush=True)
        raise HTTPException(status_code=500, detail=f"Model comparison failed: {exc}")

# -----------------------------------------------------------------------------
# History and alert APIs
# -----------------------------------------------------------------------------
@app.get("/history")
def get_history(limit: int = Query(30, ge=1, le=200)):
    with database() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    items = []
    for row in rows:
        metrics = json.loads(row["metrics_json"]) if row["metrics_json"] else None
        items.append({
            "id": int(row["id"]), "created_at": row["created_at"],
            "dataset": row["dataset"], "model": row["model"], "filename": row["filename"],
            "total_records": int(row["total_records"]), "normal_traffic": int(row["normal_traffic"]),
            "detected_threats": int(row["detected_threats"]),
            "elapsed_seconds": float(row["elapsed_seconds"]), "metrics": metrics,
        })
    return {"items": items, "count": len(items)}


@app.delete("/history")
def clear_history():
    with database() as conn:
        conn.execute("DELETE FROM scans")
    return {"status": "cleared"}


@app.get("/alerts")
def get_alerts(
    status: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    q: Optional[str] = Query(None, max_length=120),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    clauses, params = [], []
    if status and status.lower() != "all":
        if status.lower() not in {"new", "reviewed", "resolved"}:
            raise HTTPException(status_code=422, detail="status must be new, reviewed or resolved")
        clauses.append("a.status = ?")
        params.append(status.lower())
    if severity and severity.lower() != "all":
        if severity.lower() not in {"low", "medium", "high"}:
            raise HTTPException(status_code=422, detail="severity must be low, medium or high")
        clauses.append("a.severity = ?")
        params.append(severity.lower())
    if q:
        clauses.append("(a.source_ip LIKE ? OR a.destination_ip LIKE ? OR CAST(a.row_number AS TEXT) LIKE ? OR a.record_json LIKE ?)")
        pattern = f"%{q}%"
        params.extend([pattern, pattern, pattern, pattern])
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    with database() as conn:
        total = conn.execute("SELECT COUNT(*) FROM alerts a" + where, params).fetchone()[0]
        rows = conn.execute(
            """SELECT a.*, s.dataset, s.model, s.filename
               FROM alerts a JOIN scans s ON s.id=a.scan_id""" + where +
            " ORDER BY a.id DESC LIMIT ? OFFSET ?", params + [limit, offset]
        ).fetchall()
    items = []
    for row in rows:
        items.append({
            "id": int(row["id"]), "scan_id": int(row["scan_id"]),
            "created_at": row["created_at"], "row_number": int(row["row_number"]),
            "severity": row["severity"], "model_score": float(row["model_score"]),
            "similarity_to_normal": row["similarity_to_normal"],
            "source_ip": row["source_ip"], "destination_ip": row["destination_ip"],
            "status": row["status"], "dataset": row["dataset"], "model": row["model"],
            "filename": row["filename"], "record": json.loads(row["record_json"]),
            "meta": json.loads(row["meta_json"]),
        })
    return {"items": items, "total": int(total), "limit": limit, "offset": offset}


@app.patch("/alerts/{alert_id}")
def update_alert(alert_id: int, payload: dict = Body(...)):
    new_status = str(payload.get("status", "")).strip().lower()
    if new_status not in {"new", "reviewed", "resolved"}:
        raise HTTPException(status_code=422, detail="status must be new, reviewed or resolved")
    with database() as conn:
        cursor = conn.execute("UPDATE alerts SET status=? WHERE id=?", (new_status, alert_id))
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Alert not found")
        row = conn.execute("SELECT id,status FROM alerts WHERE id=?", (alert_id,)).fetchone()
    return {"id": int(row["id"]), "status": row["status"]}
