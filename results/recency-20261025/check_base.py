import json, sys
O, LA, CA = sys.argv[1:4]
la, lb = json.load(open(LA))["lines"], json.load(open(O + "/lines_base.json"))["lines"]; ca, cb = json.load(open(CA)), json.load(open(O + "/conf_base.json"))
print("base lines equal adopted lines:", la == lb, "| base 2026 conf equal adopted:", ca["whole"] == cb["whole"] and ca["per_metric"] == cb["per_metric"])
