# coffer

Runs Windows programs on Linux and macOS.

```
zig build
zig-out/bin/coffer PROGRAM.exe
```

It loads the program into memory and runs its code directly on the CPU. When the program calls a
Windows function, it calls coffer's implementation of that function.
