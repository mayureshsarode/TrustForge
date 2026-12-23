# PRISM / TrustForge — Module 3 (Link, QR & Payment Analysis) Integration Bundle

This bundle contains all **13 new files** for `backend/layer2/module3/`, all **12 updated existing files** (with existing code and comments preserved verbatim, and additive edits clearly tagged `[Module 3 Integration]`), plus the freshly generated 7-feature dataset and trained Random Forest model (`rf_model.joblib`).

## How to Apply to Your Local `PRISM-main` Folder (macOS)

1. Unzip `prism_module3_integration.zip` (for example into `~/Downloads/prism_module3_integration`).
2. Copy the folders right onto your `PRISM-main` repo:
   ```bash
   cp -R ~/Downloads/prism_module3_integration/backend/ /Users/dk9595c/Downloads/PRISM-main/backend/
   cp -R ~/Downloads/prism_module3_integration/frontend/ /Users/dk9595c/Downloads/PRISM-main/frontend/
   ```
3. Install the new backend packages inside your virtual environment:
   ```bash
   cd /Users/dk9595c/Downloads/PRISM-main/backend
   source .venv/bin/activate
   pip install -r requirements.txt
   ```
4. Run the offline Module 3 unit test suite (12 tests):
   ```bash
   cd /Users/dk9595c/Downloads/PRISM-main/backend
   pytest layer2/module3/tests/test_module3.py -v
   ```
5. (Optional) Regenerate and retrain the 7-feature Random Forest anytime:
   ```bash
   cd /Users/dk9595c/Downloads/PRISM-main/backend/layer3/scripts
   python generate_dataset.py
   python train_rf.py
   ```
