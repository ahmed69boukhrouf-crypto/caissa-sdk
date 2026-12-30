#!/bin/bash -eu
$CC $CFLAGS -I. $LIB_FUZZING_ENGINE fuzz_aead.c -o $OUT/fuzz_caissa4096_aead
