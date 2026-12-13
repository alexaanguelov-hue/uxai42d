import { handleState } from "../../../lib/clinic/server";

export async function POST(request: Request): Promise<Response> {
  return handleState(request);
}
