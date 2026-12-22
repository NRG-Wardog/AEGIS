# Documentation

Start with the [project README](../README.md). These are the detailed notes behind it.

**The engineering reports are records of earlier revisions.** Each names the
revision it measured, and its numbers apply to that revision. Current results
are in the project README.

## Guides

- [Architecture of the A–G policy path](ARCHITECTURE.md)
- [Policy grammar](POLICY_GRAMMAR.md), [compiler guide](../chatbot/COMPILER_GUIDE.md), [compiler interface](../chatbot/COMPILER_INTERFACE.md)
- [Generic MCP catalogs](GENERIC_GUIDE.md), [hybrid (LLM-assisted) mode](HYBRID_GUIDE.md), [HTTP adapter](REST_GUIDE.md)
- [Adapters](ADAPTERS.md), [extended gateway](EXTENDED_GATEWAY.md), [advanced extensions](ADVANCED_EXTENSIONS.md), [control catalog](CONTROL_CATALOG.md)
- [Production](PRODUCTION_GUIDE.md), [PostgreSQL authority](POSTGRES_AUTHORITY.md), [distributed deployment](DISTRIBUTED_DEPLOYMENT.md), [resource limits](RESOURCE_LIMITS.md)
- [Local sandbox target, policy H](SANDBOX_TARGET.md), [sample policies](SAMPLE_POLICIES.md)
- Other demos: [live CRM demo](DEMO_LIVE.md), [banking variant](DEMO_BANKING.md)

## Engineering reports

- Coverage: [capabilities](CAPABILITY_COVERAGE.md), [requirements](REQUIREMENTS_MATRIX.md), [source completion](SOURCE_COMPLETION.md), [generalization](GENERALIZATION_REPORT.md)
- Qualification: [report](QUALIFICATION_REPORT.md), [closure](ENGINEERING_CLOSURE.md), [acceptance data](FINAL_ACCEPTANCE.json), [audit of the first 10,000 cases](EXISTING_10000_CASE_AUDIT.md)
- Language: [coupled end-to-end](COUPLED_E2E_REPORT.md), [benchmark specification](NLP_BENCHMARK_SPEC.md), [coverage](NLP_COVERAGE_REPORT.md), [semantic accuracy](SEMANTIC_ACCURACY_REPORT.md), [LLM](LLM_QUALIFICATION_REPORT.md), [SubQ integration](SUBQ_INTEGRATION_REPORT.md), [spaCy ablation](SPACY_ABLATION_REPORT.md)
- System: [performance](PERFORMANCE_REPORT.md), [hardware](HARDWARE_AWARE_PERFORMANCE_REPORT.md), [high availability](DISTRIBUTED_HA_REPORT.md), [evolution](SYSTEM_EVOLUTION_REPORT.md), [Policy Studio](POLICY_STUDIO_REPORT.md)
- Security and review notes: [security scope](SECURITY_REVIEW.md), [visual review of the first slides](VISUAL_REVIEW.md)
- Research draft, on an older revision: [note](RESEARCH_NOTE.md), [paper](../research-paper.pdf)
- Superseded: [first slides, 18 December](archive/slides-2026-12-18.html)
