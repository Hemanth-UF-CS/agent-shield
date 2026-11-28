import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

MODEL_DIR = Path(__file__).resolve().parents[1] / "models" / "agentshield-minilm"
