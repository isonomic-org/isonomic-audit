init(Req, State) ->
    {ok, Req, State}.
init(Req, State) -> {cowboy_rest, Req, State}.
Dispatch = cowboy_router:compile([{'_', [{"/", hello_handler, []}]}]),
cowboy_router:compile([{Host, Routes}])
Id = cowboy_req:binding(id, Req),
Qs = cowboy_req:qs(Req),
{ok, Body, Req2} = cowboy_req:read_body(Req),
Auth = cowboy_req:header(<<"authorization">>, Req),