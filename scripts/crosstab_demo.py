import sys
import pandas as pd

pd.set_option("display.width", 200)
pd.set_option("display.max_columns", None)

f = sys.argv[1] if len(sys.argv) > 1 else "outputs/demo_predictions.csv"
r = pd.read_csv(f)
r = r[r["valid"]]
print(pd.crosstab(r["true_label"], r["prediction"]))