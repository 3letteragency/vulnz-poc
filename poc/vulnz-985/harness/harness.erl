%% Deterministic provider-level harness for the EMQX enhanced-authentication
%% username binding flaw.
%%
%% The harness runs the real SCRAM-SHA-256 exchange twice: once with the
%% vulnerable provider path (emqx_utils_scram:authenticate/7, as called by the
%% 6.1.5 SCRAM providers) and once with the fixed path
%% (emqx_authn_utils:authenticate_scram/5 from 6.1.6).
%%
%% The CONNECT username and the SCRAM username are separate inputs, exactly as
%% they are on the wire: the MQTT CONNECT packet carries `username`, while the
%% SCRAM client-first message carries the SCRAM identity.  The vulnerable
%% provider authenticates the SCRAM identity but never binds it to the MQTT
%% username, so a client that knows any valid SCRAM credential can request a
%% different session username.
-module(harness).
-export([main/1]).

-define(ALGORITHM, sha256).
-define(ITERATIONS, 4096).
-define(PASSWORD, <<"correct horse battery staple">>).
-define(SCRAM_USER, <<"scram-user">>).
-define(OTHER_USER, <<"admin">>).

main([Variant0]) ->
    Variant = list_to_atom(Variant0),
    Config = #{algorithm => ?ALGORITHM, iteration_count => ?ITERATIONS},
    {StoredKey, ServerKey, Salt} =
        sasl_auth_scram:generate_authentication_info(?PASSWORD, Config),
    Retrieve =
        fun(User) ->
            case User of
                ?SCRAM_USER ->
                    {ok, #{
                        stored_key => StoredKey,
                        server_key => ServerKey,
                        salt => Salt,
                        is_superuser => false
                    }};
                _ ->
                    {error, not_found}
            end
        end,
    OnErr = fun(_Msg, _Reason) -> ok end,
    ResultKeys = [is_superuser],
    run(Variant, mismatch, ?OTHER_USER, ?PASSWORD, Retrieve, Config, ResultKeys, OnErr),
    run(Variant, match, ?SCRAM_USER, ?PASSWORD, Retrieve, Config, ResultKeys, OnErr),
    run(Variant, empty_connect_username, <<>>, ?PASSWORD, Retrieve, Config, ResultKeys, OnErr),
    run(Variant, wrong_password, ?SCRAM_USER, <<"wrong password">>, Retrieve, Config, ResultKeys, OnErr),
    halt(0);
main(_) ->
    io:format("usage: harness <vulnerable|fixed>~n"),
    halt(2).

run(Variant, CaseName, ConnectUser, Password, Retrieve, Config, ResultKeys, OnErr) ->
    ClientFirst = sasl_auth_scram:client_first_message(?SCRAM_USER),
    Credential0 = #{
        username => ConnectUser,
        auth_method => <<"SCRAM-SHA-256">>,
        auth_data => ClientFirst,
        auth_cache => #{}
    },
    {continue, ServerFirst, ServerCache} =
        provider_authenticate(Variant, Credential0, Config, Retrieve, OnErr, ResultKeys),
    {continue, ClientFinal, _ClientCache} =
        sasl_auth_scram:check_server_first_message(ServerFirst, #{
            client_first_message => ClientFirst,
            password => Password,
            algorithm => maps:get(algorithm, Config)
        }),
    Credential1 = Credential0#{
        auth_data => ClientFinal,
        auth_cache => ServerCache
    },
    Result = provider_authenticate(Variant, Credential1, Config, Retrieve, OnErr, ResultKeys),
    io:format(
        "case=~s variant=~s connect_username=~s scram_username=~s result=~s~n",
        [CaseName, Variant, printable(ConnectUser), ?SCRAM_USER, normalize(Result)]
    ).

%% 6.1.5: the SCRAM providers call emqx_utils_scram:authenticate/7 directly and
%% pass the successful result through without comparing identities.
provider_authenticate(vulnerable, Credential, Config, Retrieve, OnErr, ResultKeys) ->
    #{auth_method := Method, auth_data := Data, auth_cache := Cache} = Credential,
    emqx_utils_scram:authenticate(Method, Data, Cache, Config, Retrieve, OnErr, ResultKeys);
%% 6.1.6: the providers call emqx_authn_utils:authenticate_scram/5, which wraps
%% the retrieve callback and checks the SCRAM identity against Credential.username.
provider_authenticate(fixed, Credential, Config, Retrieve, OnErr, ResultKeys) ->
    emqx_authn_utils:authenticate_scram(Credential, Config, Retrieve, OnErr, ResultKeys).

normalize({ok, Info, _ServerFinal}) ->
    case maps:get(is_superuser, Info, false) of
        true -> <<"authenticated:is_superuser=true">>;
        false -> <<"authenticated:is_superuser=false">>
    end;
normalize({error, Reason}) ->
    iolist_to_binary(io_lib:format("error:~p", [Reason]));
normalize(Other) ->
    iolist_to_binary(io_lib:format("unexpected:~p", [Other])).

printable(<<>>) -> <<"empty">>;
printable(Bin) -> Bin.
