"""Explicit loopback-only demo entrypoint. No operational config is imported before mode selection."""
import os

def main():
    os.environ["HONEYNET_DEMO"] = "1"
    from src.demo_data import seed_demo
    seed_demo()
    import uvicorn
    from src.api import app
    raw_port = os.environ.get("HONEYNET_DEMO_PORT") or "8003"
    port = int(raw_port)
    uvicorn.run(app, host="127.0.0.1", port=port, proxy_headers=False)

if __name__ == "__main__":
    main()
