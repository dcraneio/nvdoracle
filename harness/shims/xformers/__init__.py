"""Minimal stand-in for the one xformers symbol NeoBERT's remote code imports.

NeoBERT's model.py does `from xformers.ops import SwiGLU` unconditionally. xformers has
no build for the training image's torch 2.13 / CUDA 13. This package provides SwiGLU
with the same parameter names and math as xformers.ops.SwiGLU (packed weights):
w12: Linear(in, 2*hidden), w3: Linear(hidden, out); y = w3(silu(a) * b), (a, b) = w12(x).chunk(2).
It is put on PYTHONPATH only for NeoBERT runs, and the run manifest records that.
"""
