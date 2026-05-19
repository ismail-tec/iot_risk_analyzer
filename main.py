import uvicorn
from fastapi import FastAPI, Depends
from fastapi.staticfiles import StaticFiles
from api.routes import router
import os
from ml.train import ModelTrainer

app = FastAPI(
    title="IoT Device Authentication Risk Analyzer",
    description="Security system that monitors IoT device connection attempts and classifies risk using ML.",
    version="1.0.0"
)

# Include routes
app.include_router(router, prefix="/api/v1")

# Mount static files for Dashboard
app.mount("/dashboard", StaticFiles(directory="static", html=True), name="static")

@app.on_event("startup")
async def startup_event():
    """
    Ensure the model exists on startup. If not, train it.
    """
    model_path = 'models/saved/risk_model.joblib'
    if not os.path.exists(model_path):
        print("Model not found. Training initial model...")
        trainer = ModelTrainer(data_path='data/sample_logs.csv', model_dir='models/saved')
        trainer.train()

@app.get("/")
async def root():
    return {
        "message": "IoT Risk Analyzer API is running",
        "docs": "/docs",
        "version": "1.0.0"
    }

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
