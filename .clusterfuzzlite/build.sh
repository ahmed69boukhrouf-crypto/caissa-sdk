#!/bin/bash -eu
$CC $CFLAGS -std=gnu99 -I. fuzz_aead.c -o "$OUT/fuzz_aead" $LIB_FUZZING_ENGINE
