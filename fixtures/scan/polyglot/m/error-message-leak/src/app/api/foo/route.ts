try { run(); } catch (err) {
  return Response.json({ error: err.message });
}
try { run(); } catch (error) {
  return NextResponse.json({ message: error.message }, { status: 500 });
}
try { run(); } catch (err) {
  return Response.json({ stack: err.stack });
}
try { run(); } catch (error) {
  return res.json({ trace: error.stack });
}
try { run(); } catch (err) {
  return res.send(err.toString());
}
try { run(); } catch (err) {
  return Response.json({ error: String(err) });
}