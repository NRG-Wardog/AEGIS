"""The Policy Studio behind server.py, one concern per module.

web: HTTP plumbing. validation: request bodies. views: GET payloads and static files.
compiling, reviews, publishing: compile then confirm. operator_actions: history,
simulation and operator control. authority: policy state. startup: configuration.

The repository root must already be importable; importing `adapter` arranges that.
"""
