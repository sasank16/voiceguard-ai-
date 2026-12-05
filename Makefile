.PHONY: run test eval benchmark serve clean

run:
	python evaluation/run_sample.py

test:
	python -m pytest -v

eval:
	python evaluation/evaluate.py

benchmark:
	python evaluation/benchmark.py

serve:
	python -m uvicorn voiceguard.main:app --host 0.0.0.0 --port 8000 --app-dir src

clean:
	rm -f *.db *.db-wal *.db-shm
