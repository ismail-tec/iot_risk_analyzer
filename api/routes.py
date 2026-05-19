from fastapi import APIRouter, Request, BackgroundTasks, WebSocket, WebSocketDisconnect, HTTPException
from api.schemas import AccessLogSchema, RiskAnalysisResponse, BatchAnalysisRequest, DeviceHistoryResponse, AlertResponse
from api.decorators import log_request, validate_device, require_api_key, async_timeout
from ml.predict import RiskPredictor
from ml.mlops import MLOpsManager
from models.analyzer import RiskAnalyzer
from models.risk_scorer import RiskScorer
from datetime import datetime
import os
import logging

router = APIRouter()
logger = logging.getLogger("IoTAuth")

# Global state for demo purposes
device_registry = {} # device_id -> device info
device_history = {} # device_id -> list of results
alerts = []
connected_clients = []

# Initialize components
analyzer = RiskAnalyzer()
mlops = MLOpsManager()

@router.post("/analyze", response_model=RiskAnalysisResponse)
@log_request
@require_api_key
@validate_device
@async_timeout(5)
async def analyze_log(log: AccessLogSchema, request: Request):
    """
    Analyze a single access log entry.
    Handles 'missing device' by creating a temporary profile.
    """
    try:
        # Check/Create device profile
        if log.device_id not in device_registry:
            device_registry[log.device_id] = {
                "id": log.device_id,
                "type": "Auto-Detected",
                "registered_at": datetime.now()
            }
            logger.info(f"New device profile created for {log.device_id}")

        # Prediction logic
        result = await analyzer.classify(log.model_dump())
        
        # Risk calculation logic
        score = RiskScorer.calculate_score(result['confidence'], result['is_suspicious'], result['anomalies'])
        level = RiskScorer.get_level(score)
        
        response = RiskAnalysisResponse(
            device_id=log.device_id,
            ip_address=log.ip_address,
            risk_level=level,
            confidence=result['confidence'],
            risk_score=score,
            anomalies_detected=result['anomalies'],
            recommendation="Block device" if level in ["HIGH", "CRITICAL"] else "Allow",
            timestamp=datetime.now()
        )
        
        # Store history
        if log.device_id not in device_history:
            device_history[log.device_id] = []
        device_history[log.device_id].append(response)
        
        # Log to MLOps
        mlops.log_prediction(log.device_id, log.model_dump(), {
            "is_suspicious": result['is_suspicious'],
            "confidence": result['confidence'],
            "risk_score": score
        })
        
        # Alert if high risk
        if level in ["HIGH", "CRITICAL"]:
            alert = AlertResponse(
                timestamp=datetime.now(),
                device_id=log.device_id,
                risk_level=level,
                description=f"Alert: {', '.join(result['anomalies'])}"
            )
            alerts.append(alert)
            await broadcast_alert(alert.model_dump())
            
        return response

    except Exception as e:
        logger.error(f"Error in /analyze: {e}")
        # Always return 200 with fallback if possible, or 422 if it's data issue.
        # But user requested NEVER 500.
        return RiskAnalysisResponse(
            device_id=log.device_id,
            ip_address=log.ip_address,
            risk_level="UNKNOWN",
            confidence=0.0,
            risk_score=0,
            anomalies_detected=["INTERNAL_ERROR"],
            recommendation="Retry later",
            timestamp=datetime.now()
        )

@router.get("/devices")
@require_api_key
async def list_devices(request: Request):
    """
    List all analyzed devices with their highest risk level recorded.
    """
    results = []
    for d_id, info in device_registry.items():
        history = device_history.get(d_id, [])
        highest_risk = "LOW"
        if history:
            # Simple risk mapping for comparison
            risk_map = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3, "UNKNOWN": 0}
            highest_risk = max(history, key=lambda x: risk_map.get(x.risk_level, 0)).risk_level
            
        results.append({
            "device_id": d_id,
            "type": info["type"],
            "risk_level": highest_risk,
            "last_activity": history[-1].timestamp if history else info["registered_at"]
        })
    return results

@router.get("/alerts")
@require_api_key
async def get_alerts_all(request: Request):
    return {"alerts": alerts}

@router.post("/train")
@require_api_key
async def train_model(request: Request, background_tasks: BackgroundTasks):
    from ml.train import ModelTrainer
    trainer = ModelTrainer(data_path='data/sample_logs.csv', model_dir='models/saved')
    async def training_task():
        accuracy, model_path = trainer.train()
        analyzer.predictor = RiskPredictor(model_path)
    background_tasks.add_task(training_task)
    return {"status": "Training started"}

@router.websocket("/ws/alerts")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    connected_clients.append(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        connected_clients.remove(websocket)

async def broadcast_alert(message: dict):
    for client in connected_clients:
        try:
            await client.send_json(message)
        except:
            continue
