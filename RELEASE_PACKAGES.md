# Publishing CAISSA Packages (`npm` / `crates.io` / `PyPI`)

All three package manifests (`package.json`, `Cargo.toml`, `pyproject.toml`) are ready and point to Zenodo v2 (`https://doi.org/10.5281/zenodo.25724626`). Run these commands with **your own** registry accounts (never share tokens in chat):

## 1. npm (`caissa-2048` — JS + optional WASM)
```bash
npm login
npm publish --access public
```
Then anyone can install via: `npm install caissa-2048`

## 2. crates.io (`caissa-2048` — Rust `no_std`)
```bash
cargo login
cargo publish
```
Then anyone can install via: `cargo add caissa-2048`

## 3. PyPI (`caissa-2048` — Python 3 zero-dep)
```bash
python3 -m pip install --upgrade build twine
python3 -m build
python3 -m twine upload dist/*
```
Then anyone can install via: `pip install caissa-2048`
