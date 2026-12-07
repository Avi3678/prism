import { supabase } from "./db";
export const listInvoices = () => supabase.from("invoices").select("*");
