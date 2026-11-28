import { Elysia } from 'elysia';
const app = new Elysia();
export const GET = app.handle;
import { Hono } from 'hono';
const app = new Hono();
export const GET = (req) => app.fetch(req);
import express from 'express';
const app = express();
export const POST = (req) => app(req);
import { Router } from 'itty-router';
const router = Router();
export const GET = (req) => router.handle(req);
const router = createRouter();
export const GET = (req) => handleRequest(req);
export async function GET(request) { return Response.json({}) }
export const POST = async (req) => Response.json({})