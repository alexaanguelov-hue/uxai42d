import { handleAct } from "../../../lib/clinic/server";

export async function POST(request: Request): Promise<Response> {
  return handleAct(request);
}
