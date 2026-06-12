# Plugin package template

Copy this directory to start a third-party plugin package:

```bash
cp -r templates/plugin ../my-plugins && cd ../my-plugins
pip install -e .
sandbox up && sandbox device add smart-camera   # discovered by name
```

Rename `secsandbox_myplugins`, edit the entry points in
`pyproject.toml`, and follow the rules in the repo's
[CONTRIBUTING.md](../../CONTRIBUTING.md): context-RNG-only determinism,
bus-only communication, simulated targets only, picklable state.
