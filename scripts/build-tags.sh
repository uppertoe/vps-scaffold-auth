#!/bin/sh
#
# build-tags.sh BUILD — print the Go build tags for an image build: nothing
# for standard, "demo" for demo. Any other value fails, so an image can be
# built only as one of the two, and its label org.backbar.gateway.build
# names the build its binary was compiled as. The Dockerfile runs this.

set -eu
case "${1-}" in
standard) printf '' ;;
demo) printf 'demo' ;;
*)
	echo "build-tags.sh: GATEWAY_BUILD must be standard or demo (got \"${1-}\")" >&2
	exit 1
	;;
esac
