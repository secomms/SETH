# SETH

Implementation of SETH signature scheme, derived from [FAEST v2.0.2 implementation](https://github.com/faest-sign/faest-arch-opt/tree/09b2ffbcd7a5fc3fbf931c9480d443056f79dfdd).

## Build

To build the project run:

```
meson setup build --buildtype=release
ninja -C build
```

## Benchmark

After building the project, run:

```
./build/test/bench_seth <number-of-iterations> 
```
E.g.

```
./build/test/bench_seth 1000 
```

## Disclaimer

Generative AI tools were used to assist during development. The authors have reviewed, tested, and take full responsibility for all code in this repository.
