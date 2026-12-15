FROM erlang:27-alpine

# Compile the pinned EMQX authentication modules once at image build time.
# ERL_LIBS lets -include_lib("snabbkaffe/include/trace.hrl") resolve to the
# local stub; the real snabbkaffe tree is not otherwise needed.
ENV ERL_LIBS=/build/stubs

WORKDIR /build
COPY stubs ./stubs
COPY fetch ./fetch
COPY harness ./harness

RUN set -eux; \
    mkdir -p ebin/common ebin/vulnerable ebin/fixed; \
    erlc -o ebin/common \
        fetch/sasl_auth_scram.erl \
        fetch/emqx_utils_scram.erl \
        harness/harness.erl; \
    erlc -I stubs -I fetch -o ebin/vulnerable fetch/6.1.5/emqx_authn_utils.erl; \
    erlc -I stubs -I fetch -o ebin/fixed fetch/6.1.6/emqx_authn_utils.erl; \
    test -f ebin/common/harness.beam; \
    test -f ebin/vulnerable/emqx_authn_utils.beam; \
    test -f ebin/fixed/emqx_authn_utils.beam

# No target service: the harness is the target.  Run with --network none.
CMD ["erl", "-noshell", "-pa", "/build/ebin/common", "-pa", "/build/ebin/vulnerable", \
     "-eval", "harness:main([\"vulnerable\"])", "-s", "init", "stop"]
