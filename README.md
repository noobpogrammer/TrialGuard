# TrialGuard

A classroom experiment in free trial abuse detection. Nova AI accepts a trial request. TrialGuard combines a neural network score with 15 forward-chaining rules and stores the result in SQLite.

[Read the illustrated guide](docs/TrialGuard.pdf) · [Signup screenshot](docs/signup.png)

![Dashboard with approved, pending and rejected registrations](docs/dashboard.png)

## Run locally on macOS

Use Python 3.12. Run these commands in the folder containing app.py.

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python train.py
python -m unittest -v
python app.py
```

Open [Nova AI](http://127.0.0.1:3000/) and [TrialGuard](http://127.0.0.1:3000/admin). To restart, activate the environment and run `python app.py`. Training generates model.joblib locally. Only load a model you trust.

## Reproduce the demo

Use a fresh demo database and one browser profile. Keep Phone verified checked. Use a throwaway password. The browser never submits it.

| Email | Payment | Expected result |
| --- | --- | --- |
| avery@example.com | Payment_001 | Approved |
| avery@example.com | Payment_001 | Duplicate, no new row |
| jules@example.com | Payment_002 | Pending |
| avery2@example.com | Payment_001 | Rejected |

Open View on Jules to approve or reject the pending request. Reset test data deletes all demo rows after confirmation. The test suite runs in a temporary database.

## What the numbers mean

The generator in train.py samples 20,000 synthetic rows with a fixed seed. The [BAF study](https://proceedings.neurips.cc/paper_files/paper/2022/hash/d9696563856bd350e4e7ac5e5812f23c-Abstract-Datasets_and_Benchmarks.html) informed the choice of signals. All distributions are teaching assumptions. No banking records are used. The 94.83% test accuracy in the guide measures the network alone on this generator.

The browser ID identifies a profile for this origin. A network address can be shared. Payment tokens and the phone checkbox are simulations. The model score is uncalibrated. The policy in app.py prioritizes denial over review and defaults to approval.

## Scope

Keep this demo on localhost. There is no administrator authentication. Anyone with access can read and reset the test records. Use fictional details. The app stores names and emails. Database files, trained models and virtual environments are excluded from Git.

The signup and dashboard scripts are in static/. Chart.js 4.4.7 is bundled under its [MIT license](static/Chart-LICENSE.md).
