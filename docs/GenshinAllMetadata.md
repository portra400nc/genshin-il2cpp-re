# Complete Genshin metadata export

The matched `GenshinImpact.exe`, `global-metadata.dat`, and
`startup-metadata.dat` contain 77 IL2CPP image ranges. Export every range
offline with:

```sh
python3 python/export_genshin_metadata.py \
  game/GenshinImpact.exe game/global-metadata.dat \
  game/startup-metadata.dat out/GenshinAllMetadata.json \
  --all-images
```

The current export contains 91,334 named types, 754,750 methods, 454,101
fields, and 732,045 non-null native method addresses. Two slots in the
91,336-entry type-definition table are outside the 77 image ranges. The
output is about 190 MiB and stays in ignored `out/` rather than Git.

This is a complete image metadata map for the matched build. It identifies
method names and native addresses. It does not reconstruct C# method bodies
from native code. `ghidra/` has small scripts for decompiling
specific native functions when a bridge or wrapper needs one. A full Ghidra
decompilation of all 732,045 addressed methods would create a much larger
artifact without verifying that UnityExplorer's calls work at runtime.
