.PHONY: examen-test examen-e2e

examen-test:
	mkdir -p resultados
	PYTHONPATH=cna/services pytest cna/services/tests/test_unit_auth_c.py --junitxml=resultados/unit.xml

examen-e2e:
	mkdir -p resultados
	docker compose -f examen/stubs/docker-compose.examen.yml up -d --build
	@trap 'docker compose -f examen/stubs/docker-compose.examen.yml down -v' EXIT; \
	for i in $$(seq 1 30); do \
		if curl -fsS http://127.0.0.1:18080/monolito/health >/dev/null 2>&1; then break; fi; \
		sleep 1; \
	done; \
	PYTHONPATH=cna/services pytest cna/services/tests/test_e2e_auth_c.py --junitxml=resultados/e2e.xml && \
	bash examen/verificar.sh