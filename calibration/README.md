# calibration

This directory will hold synthetic seeded-bug fixtures: deliberately divergent
MCP server configurations with known desync behavior.

They exist to measure the harness's detection rate, verify the disagreement
classifier, and catch regressions as the fuzzing engines and oracle evolve.
