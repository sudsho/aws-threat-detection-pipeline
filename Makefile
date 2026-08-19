.PHONY: install test lint package deploy plan smoke smoke-aws simulate dashboard clean

PY ?= python
TF ?= terraform
TF_DIR ?= terraform
ENV ?= dev

install:
	$(PY) -m pip install -r requirements.txt

test:
	$(PY) -m pytest tests/ -v

test-fast:
	$(PY) -m pytest tests/ -x --ff -q

lint:
	$(PY) -m pyflakes lambdas/ src/ tests/ || true

package:
	bash scripts/package_lambdas.sh

plan:
	cd $(TF_DIR) && $(TF) init -input=false && $(TF) plan -var-file=env/$(ENV).tfvars

deploy:
	bash scripts/deploy.sh $(ENV)

# Offline smoke: runs the whole pipeline logic locally, no AWS, no creds.
smoke:
	$(PY) scripts/smoke.py

# Smoke against a real deployed stack (needs AWS creds + a deployed pipeline).
smoke-aws:
	bash scripts/smoke.sh $(ENV)

simulate:
	$(PY) -m src.local.simulate --type CryptoCurrency:EC2/BitcoinTool.B

dashboard:
	$(PY) -m streamlit run analyst_dashboard/app.py

clean:
	rm -rf build/ dist/ *.zip
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
