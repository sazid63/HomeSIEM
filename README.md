# HomeSIEM

A terminal dashboard for a home-lab security monitoring project. This public-facing preview contains UI source and synthetic example data only. It is not a copy of a live deployment.

![HomeSIEM terminal dashboard showing a synthetic demonstration](docs/homesiem-demo.png)

## Run the demo

Install dependencies with `python -m pip install -r requirements.txt`, then run `python deck/socdeck/overview.py`. The preview uses synthetic data, not your computer’s event logs or network.

## What is not included

Live event records, credentials, network settings, device inventories, packet captures, deployment scripts, and private Git history are not part of this export. The sample site uses reserved documentation addresses and fictional device labels. The preview does not claim to be a turnkey SIEM or a production detection service.

## Run privacy checks

From this directory, run `python tools/check_public_export.py`, then `python -m unittest discover -s tests -v`. The checks are a first pass, not a substitute for human review of new assets and changes.
