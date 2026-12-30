# Remaining work

1. Supply licensed DeepURLBench data and PyArrow. Verify the schema and actual label spellings. Run the frozen external evaluation once, retain the audit files and generate the comparison figure.
2. Investigate the development diagnostic failures and calibration on new development data. Reserve a new independent holdout before selecting future versions. Never optimize using the archived internal results.
3. Exercise the candidate training workflow with a sufficient reviewed queue and perform a documented rollback drill. Extend support for genuinely new domains only after separating future evaluation groups.
4. Test the UI at phone and desktop sizes, local Ollama generation, PDF pagination with unusually long reports and the ten-second goal on authorized controlled fixtures. Add performance tests for concurrent users.
5. Verify operational privacy controls, data retention and secure deployment before serving other users.
