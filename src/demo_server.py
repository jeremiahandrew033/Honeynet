"""Explicit loopback-only demo entrypoint. No operational config is imported before mode selection."""
import os

def main():
    os.environ["HONEYNET_DEMO"] = "1"
    from src.demo_data import seed_demo
    seed_demo()
    import uvicorn
    from src.api import app
    uvicorn.run(app, host="127.0.0.1", port=8003, proxy_headers=False)

if __name__ == "__main__":
    main()
