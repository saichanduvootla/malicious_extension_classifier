"""End-to-end: generate data -> extract features -> benchmark/train -> explain."""
import argparse

from src import explain, feature_extraction, generate_dataset, train

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-generate", action="store_true",
                    help="use your own data/raw_extensions + data/labels.csv")
    args = ap.parse_args()
    if not args.skip_generate:
        print("=== Step 1: generate labeled extension corpus ===")
        generate_dataset.generate()
    print("\n=== Step 2: static feature extraction ===")
    feature_extraction.build_feature_table()
    print("\n=== Step 3: benchmark + train + evaluate ===")
    train.main()
    print("\n=== Step 4: SHAP explainability ===")
    explain.main()
    print("\nDone. See reports/ for metrics and charts, models/ for the trained model.")
