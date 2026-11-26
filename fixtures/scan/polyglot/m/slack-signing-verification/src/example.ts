import { App } from "@slack/bolt";
export async function POST(req: Request) {
  return new Response("ok");
}
import { App } from "@slack/bolt";
const app = new App({ signingSecret: process.env.SLACK_SIGNING_SECRET });
import { App } from "@slack/bolt";
app.command("/hello", async ({ ack }) => { await ack(); });
import { App } from "@slack/bolt";
app.action("button_click", async ({ ack }) => { await ack(); });
import { App } from "@slack/bolt";
app.event("message", async ({ event }) => {});
import { App } from "@slack/bolt";
app.view("modal_submit", async ({ ack }) => { await ack(); });
import { App } from "@slack/bolt";
app.shortcut("global_shortcut", async ({ ack }) => { await ack(); });
import { AwsLambdaReceiver } from "@slack/bolt";
const receiver = new AwsLambdaReceiver({ signingSecret: "x" });
import { verifySlackRequest } from "@slack/web-api";
verifySlackRequest({ body, signingSecret });
import { createHmac } from "crypto";
const SLACK_SIGNING_SECRET = process.env.SLACK_SIGNING_SECRET;
const hmac = crypto.createHmac("sha256", slackSecret);