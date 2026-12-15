"""``python -m agentshield_agents.runner`` serves the runner on $PORT (default 8000)."""

import os

import uvicorn

from agentshield_agents.runner.app import app_from_env

if __name__ == "__main__":
    uvicorn.run(app_from_env(), host=os.environ.get("HOST", "0.0.0.0"), port=int(os.environ.get("PORT", "8000")))
