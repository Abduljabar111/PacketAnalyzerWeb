import argparse
import os
import sys
from pathlib import Path

from dotenv import load_dotenv


def main() -> None:
    bundle_root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
    os.environ["FRONTEND_DIST"] = str(bundle_root / "frontend" / "dist")
    roaming_directory = Path(
        os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming")
    )
    load_dotenv(roaming_directory / "PacketAnalyzerWeb" / ".env")

    parser = argparse.ArgumentParser(description="PacketAnalyzerWeb desktop API")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    arguments = parser.parse_args()
    if arguments.host != "127.0.0.1":
        parser.error("The desktop API must bind to loopback only.")
    if not 1 <= arguments.port <= 65535:
        parser.error("The API port must be between 1 and 65535.")

    from app.main import app
    import uvicorn

    uvicorn.run(app, host=arguments.host, port=arguments.port, log_level="info", proxy_headers=False)


if __name__ == "__main__":
    main()
