.PHONY: install demo benchmark dashboard test lint

install:
	pip install -e ".[dev,dashboard]"

demo:
	python scripts/run_demo.py

benchmark:
	python scripts/benchmark_cidr.py

dashboard:
	streamlit run app/dashboard.py

test:
	pytest -v

lint:
	ruff check src tests scripts app dags
