window.addEventListener("message", (event) => {
  document.body.innerHTML = event.data;
});
window.addEventListener('message', handleMsg);
iframe.onmessage = (e) => {
  console.log(e.data);
};
frame.onmessage = function (e) { dispatch(e.data); };
addEventListener("message", function (event) {
  if (event.origin !== "https://trusted.example") return;
  doStuff(event.data);
});