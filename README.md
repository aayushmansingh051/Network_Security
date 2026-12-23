# Phishing Website Detector — Network Security

An end-to-end machine learning web application for real-time phishing URL classification, engineered with **Python**, **FastAPI**, and **scikit-learn**. Designed for lightweight, stateless cloud inference, it supports both interactive single-URL scanning and batch CSV scoring without requiring external database or container orchestration dependencies at runtime.

* **Live Demo:** [https://network-security-1-ss9k.onrender.com/](https://network-security-1-ss9k.onrender.com/)
* **Interactive API Docs (Swagger UI):** [https://network-security-1-ss9k.onrender.com/docs](https://network-security-1-ss9k.onrender.com/docs)
* **Source Code:** [https://github.com/aayushmansingh051/Network_Security](https://github.com/aayushmansingh051/Network_Security)

> **Note:** Hosted on Render's free tier; after periods of inactivity, the initial cold-start request may take ~30–60 seconds to wake the service.

---

## Table of Contents
* [Key Capabilities](#key-capabilities)
* [System Architecture](#system-architecture)
* [Tech Stack](#tech-stack)
* [Repository Structure](#repository-structure)
* [Local Setup & Verification](#local-setup--verification)
* [Cloud Deployment (Render)](#cloud-deployment-render)
* [Engineering Trade-offs & Known Limitations](#engineering-trade-offs--known-limitations)
* [Roadmap](#roadmap)
* [Author](#author)

---

## Key Capabilities
* **Real-Time Single URL Scanning:** Parses a raw URL, extracts lexical and structural indicators via `feature_extractor.py`, and returns an immediate `Legitimate` vs. `Phishing` classification.
* **Batch Inference via CSV:** Accepts uploaded CSV datasets matching the training feature schema and renders structured predictions through server-side Jinja2 templates.
* **Stateless Artifact Serving:** Loads pre-serialized preprocessing and classification pipelines directly from `final_model/` at runtime for fast, low-overhead predictions.
* **Self-Documenting REST API:** Automatically exposes OpenAPI / Swagger documentation at `/docs` for contract testing and integration verification.

---

## System Architecture

```text
Client (Browser / API Consumer)
   │
   ▼
FastAPI Server (app.py)
   ├── Single URL Scan ──► feature_extractor.py ──┐
   │                                              ├──► final_model/ (Preprocessor + Estimator)
   └── Batch CSV Upload ──────────────────────────┘
                                                  │
                                                  ▼
                                   Prediction (Legitimate / Phishing)
                                                  │
                                                  ▼
                                      Jinja2 HTML View / JSON
```

---

## Tech Stack

| Layer | Technology | Rationale |
| :--- | :--- | :--- |
| **API & Runtime** | FastAPI, Uvicorn | High-throughput ASGI serving (`app:app`) with native OpenAPI generation |
| **Web UI** | Jinja2Templates | Lightweight server-rendered interface without separate frontend build overhead |
| **ML Pipeline** | scikit-learn (`1.5.1`), NumPy, Pandas | Version-pinned for deterministic unpickling and artifact consistency |
| **Config & Utils** | PyYAML | Clean YAML parsing and utility helpers in `networksecurity/utils/` |
| **Cloud Hosting** | Render Web Service | Automated deployment directly from the `main` branch |

---

## Repository Structure

```text
Network_Security/
├── app.py                   # FastAPI entry point, routes, and template wiring
├── feature_extractor.py     # Raw URL -> ML feature vector pipeline
├── final_model/             # Serialized preprocessor & trained model artifacts
├── networksecurity/
│   └── utils/
│       └── main_utils/
│           └── utils.py     # YAML & model loading utilities
├── templates/               # Jinja2 HTML views for the web interface
├── requirements.txt         # Pinned Python runtime dependencies
├── setup.py                 # Package metadata
└── README.md                # Project documentation
```

---

## Local Setup & Verification

Run the project locally inside an isolated virtual environment (Windows PowerShell):

```powershell
# 1. Clone the repository
git clone https://github.com/aayushmansingh051/Network_Security.git
cd Network_Security

# 2. Create and activate a virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# 3. Install dependencies
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

# 4. Start the development server
python -m uvicorn app:app --reload
```

### Verification Endpoints
* **Web Interface:** `http://127.0.0.1:8000/`
* **API Docs (Swagger UI):** `http://127.0.0.1:8000/docs`

---

## Cloud Deployment (Render)

| Setting | Value |
| :--- | :--- |
| **Live URL** | `https://network-security-1-ss9k.onrender.com/` |
| **Branch** | `main` |
| **Build Command** | `pip install -r requirements.txt` |
| **Start Command** | `uvicorn app:app --host 0.0.0.0 --port $PORT` |
| **Recommended Env Var** | `PYTHON_VERSION` pinned to match `scikit-learn==1.5.1` compatibility |

---

## Engineering Trade-offs & Known Limitations
* **Version Pinning Requirement:** Unpickling scikit-learn estimators across minor/major versions can trigger warnings or runtime failures; training and serving environments must stay aligned on `1.5.1`.
* **Lexical Feature Blind Spots:** Predictions relying solely on URL structure can misclassify newly registered or synthetic lookalike domains (e.g., `www.fakebank.com`) when those patterns are underrepresented in training data.
* **Schema Coupling on Batch Uploads:** CSV inference assumes strict column alignment with the fitted preprocessor; malformed inputs should be validated prior to calling `predict`.
* **Artifact Management:** Committing serialized model binaries to Git simplifies Render deployment at the cost of slightly larger repository clone sizes.

---

## Roadmap
- [ ] Add strict Pydantic request/response schemas and explicit HTTP error handling for malformed URLs and CSV payloads.
- [ ] Enrich lexical URL features with DNS age, TLS certificate inspection, and WHOIS signals (with bounded timeouts) to reduce false negatives on deceptive domains.
- [ ] Introduce automated `pytest` smoke tests in CI covering `/`, `/docs`, feature-vector shape invariants, and batch scoring.

---

## Author
**Aayushman Singh**  
GitHub: [@aayushmansingh051](https://github.com/aayushmansingh051)
