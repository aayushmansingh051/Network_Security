import sys
import os
import pandas as pd
from dotenv import load_dotenv

from fastapi import FastAPI, File, UploadFile, Request, Form, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, FileResponse
from fastapi.templating import Jinja2Templates
from uvicorn import run as app_run

from networksecurity.exception.exception import NetworkSecurityException
from networksecurity.logging.logger import logging
from networksecurity.utils.main_utils.utils import load_object
from networksecurity.utils.ml_utils.model.estimator import NetworkModel
from feature_extractor import extract_features_from_url, FEATURE_COLUMNS

load_dotenv()

app = FastAPI(
    title="Network Security — Phishing Detection",
    description="Real-time URL phishing analysis and batch CSV prediction API (Local Mode).",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

templates = Jinja2Templates(directory="./templates")

MODEL_CACHE = {"network_model": None}

FEATURE_LABELS = {
    "having_IP_Address": "IP Address in URL",
    "URL_Length": "URL Length",
    "Shortining_Service": "URL Shortener",
    "having_At_Symbol": "'@' Symbol Redirect",
    "double_slash_redirecting": "Double Slash '//' Redirect",
    "Prefix_Suffix": "Hyphen (-) in Domain",
    "having_Sub_Domain": "Subdomain Depth",
    "SSLfinal_State": "HTTPS / SSL Certificate",
    "Domain_registeration_length": "Domain Registration Length",
    "Favicon": "Favicon Source",
    "port": "Non-Standard Port",
    "HTTPS_token": "'https' Token in Domain",
    "Request_URL": "External Request URLs",
    "URL_of_Anchor": "Anchor Link Integrity",
    "Links_in_tags": "Links in Meta/Script Tags",
    "SFH": "Server Form Handler (SFH)",
    "Submitting_to_email": "Form Submits to Email",
    "Abnormal_URL": "Abnormal URL / DNS Match",
    "Redirect": "Website Forwarding / Redirects",
    "on_mouseover": "Status Bar Manipulation",
    "RightClick": "Right-Click Disabled",
    "popUpWidnow": "Pop-up Window Usage",
    "Iframe": "Hidden Iframe Redirection",
    "age_of_domain": "Domain Age",
    "DNSRecord": "DNS Record Resolution",
    "web_traffic": "Web Traffic Rank",
    "Page_Rank": "PageRank Score",
    "Google_Index": "Google Index Status",
    "Links_pointing_to_page": "Backlinks Pointing to Page",
    "Statistical_report": "Phishing Blocklist Report",
}


def get_network_model() -> NetworkModel:
    if MODEL_CACHE["network_model"] is None:
        preprocessor = load_object("final_model/preprocessor.pkl")
        final_model = load_object("final_model/model.pkl")
        MODEL_CACHE["network_model"] = NetworkModel(preprocessor=preprocessor, model=final_model)
    return MODEL_CACHE["network_model"]


@app.get("/health", tags=["system"])
async def health_check():
    model_ready = os.path.exists("final_model/model.pkl") and os.path.exists("final_model/preprocessor.pkl")
    return {"status": "ok", "mode": "local", "model_ready": model_ready}


@app.get("/", tags=["website"])
async def index(request: Request):
    return templates.TemplateResponse(request=request, name="index.html", context={})


@app.get("/train", tags=["pipeline"])
async def train_route():
    return Response(
        "Running in local mode using pre-trained artifacts in final_model/. "
        "No MongoDB connection is required."
    )


@app.post("/predict-url", tags=["prediction"])
async def predict_url(url: str = Form(...)):
    try:
        df, signals, domain = extract_features_from_url(url)
        network_model = get_network_model()
        y_pred = int(network_model.predict(df)[0])

        confidence = None
        legit_prob = None
        if hasattr(network_model.model, "predict_proba"):
            transformed = network_model.preprocessor.transform(df)
            probs = network_model.model.predict_proba(transformed)[0]
            confidence = round(float(max(probs)) * 100, 1)
            classes = list(network_model.model.classes_)
            if 1 in classes:
                legit_prob = round(float(probs[classes.index(1)]) * 100, 1)
            elif 1.0 in classes:
                legit_prob = round(float(probs[classes.index(1.0)]) * 100, 1)

        row_dict = df.iloc[0].to_dict()
        all_features = []
        safe_count = 0
        neutral_count = 0
        risk_count = 0

        for col in FEATURE_COLUMNS:
            val = int(row_dict[col])
            if val == 1:
                status = "safe"
                meaning = "Passed / Safe"
                safe_count += 1
            elif val == 0:
                status = "warn"
                meaning = "Neutral / Unknown"
                neutral_count += 1
            else:
                status = "risk"
                meaning = "Suspicious / Risk"
                risk_count += 1

            all_features.append({
                "key": col,
                "name": FEATURE_LABELS.get(col, col),
                "value": val,
                "status": status,
                "meaning": meaning,
            })

        trust_score = legit_prob if legit_prob is not None else round((safe_count / len(FEATURE_COLUMNS)) * 100, 1)
        has_risk_signal = any(s.get("status") == "risk" for s in signals)

        if has_risk_signal and y_pred == 1:
            is_genuine = False
            trust_score = min(trust_score, 35.0)
            verdict = "Suspicious / Potential Phishing Website"
            summary = (
                "Caution: Although the page structure looks clean, our live security heuristics "
                "flagged high-risk indicators (such as suspicious domain keywords, failed DNS, or SSL issues). "
                "Avoid entering sensitive details."
            )
        else:
            is_genuine = y_pred == 1
            verdict = "Genuine / Legitimate Website" if is_genuine else "Phishing / Suspicious Website"
            summary = (
                f"This website passed {safe_count} out of {len(FEATURE_COLUMNS)} security checks "
                f"with only {risk_count} risk flag(s). It appears safe to visit."
                if is_genuine
                else f"Caution: This website triggered {risk_count} risk flag(s) across {len(FEATURE_COLUMNS)} checks. "
                     f"Avoid entering passwords, OTPs, or payment details."
            )

        return {
            "url": url.strip(),
            "domain": domain,
            "prediction": 1 if is_genuine else 0,
            "is_genuine": is_genuine,
            "verdict": verdict,
            "summary": summary,
            "confidence": confidence,
            "trust_score": trust_score,
            "counts": {
                "total": len(FEATURE_COLUMNS),
                "safe": safe_count,
                "neutral": neutral_count,
                "risk": risk_count,
            },
            "signals": signals,
            "all_features": all_features,
        }
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        logging.error(f"URL prediction failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/predict", tags=["prediction"])
async def predict_route(request: Request, file: UploadFile = File(...)):
    try:
        if not file.filename.lower().endswith(".csv"):
            raise HTTPException(status_code=400, detail="Please upload a valid .csv file.")

        df = pd.read_csv(file.file)
        missing_cols = [c for c in FEATURE_COLUMNS if c not in df.columns]
        if missing_cols:
            raise HTTPException(
                status_code=400,
                detail=f"CSV is missing required feature columns: {', '.join(missing_cols[:5])}",
            )

        network_model = get_network_model()
        y_pred = network_model.predict(df[FEATURE_COLUMNS])
        df["predicted_column"] = y_pred

        os.makedirs("prediction_output", exist_ok=True)
        df.to_csv("prediction_output/output.csv", index=False)

        total_rows = len(df)
        phishing_count = int((df["predicted_column"] == 0).sum())
        safe_count = int((df["predicted_column"] == 1).sum())

        table_html = df.to_html(classes="data-table", index=False)
        return templates.TemplateResponse(
            request=request,
            name="table.html",
            context={
                "table": table_html,
                "total_rows": total_rows,
                "phishing_count": phishing_count,
                "safe_count": safe_count,
            },
        )
    except HTTPException:
        raise
    except Exception as e:
        raise NetworkSecurityException(e, sys)


@app.get("/download", tags=["prediction"])
async def download_output():
    path = "prediction_output/output.csv"
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="No prediction output found yet. Run a batch prediction first.")
    return FileResponse(path=path, filename="output.csv", media_type="text/csv")


if __name__ == "__main__":
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", 8000))
    app_run(app, host=host, port=port)