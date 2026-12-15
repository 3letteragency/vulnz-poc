%% Minimal compile-time stub for the headers used by the pinned
%% emqx_authn_utils.erl.  Only the macros referenced by that module are
%% defined; the rest of EMQX is not built and not needed for this harness.
-ifndef(EMQX_AUTHN_HRL).
-define(EMQX_AUTHN_HRL, true).

-define(AUTHN_RESOURCE_GROUP, <<"authn">>).
-define(AUTHN_CACHE, emqx_authn_cache).
-define(AUTHN_DEFAULT_ALLOWED_VARS, []).

-define(SLOG(Level, Msg), logger:log(Level, Msg)).
-define(SLOG(Level, Msg, Meta), logger:log(Level, Msg, Meta)).

-endif.
