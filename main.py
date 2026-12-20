"""Production entrypoint for the Windows Security Monitoring & AI Threat Analysis SOC."""

import os
import uvicorn

from backend.main import app


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    host = "0.0.0.0" if "PORT" in os.environ else "127.0.0.1"
    uvicorn.run(app, host=host, port=port, reload=False)
