FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y make
RUN git clone --depth 1 https://github.com/ahmed69boukhrouf-crypto/caissa-sdk.git caissa-sdk
WORKDIR caissa-sdk
COPY build.sh $SRC/
