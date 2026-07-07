# Pretrained ML models

The dragon ML classifier (`engines/dragon/ml/classifier.py`) looks for
`handler_classifier.pkl` here and falls back to heuristic scoring when it is
absent (the default in a clean checkout — no binary model is committed).

To train and drop a model:

```bash
python -m engines.dragon.ml.train --corpus data/samples --out data/models/pretrained/handler_classifier.pkl
```

Expected artifacts (all optional, heuristic fallback otherwise):

| file | produced by | consumed by |
|------|-------------|-------------|
| `handler_classifier.pkl` | scikit-learn training | `HandlerClassifier` |
| `vm_detector.pkl` | scikit-learn training | `VmDetector` |
| `bytecode_classifier.pkl` | PyTorch/sklearn | `BytecodeClassifier` |

Models are intentionally git-ignored; regenerate them locally.
