func (s *Service) ExecCommand(ctx context.Context, req *connect.Request[ExecRequest]) (*connect.Response[ExecResponse], error) {
  return nil, nil
}
func (cs *ControllerService) Run(
  ctx context.Context,
  req *connect.Request[RunRequest],
) (*connect.Response[RunResponse], error) {
  return nil, nil
}
func (s *Server) Stream(ctx context.Context, stream *connect.ServerStream[Event]) error {
  return nil
}
func (h *Handler) BidiChat(ctx context.Context, stream *connect.BidiStream[Msg, Msg]) error {
  return nil
}
func (s *Service) Upload(ctx context.Context, stream *connect.ClientStream[Chunk]) (*connect.Response[Ack], error) {
  return nil, nil
}