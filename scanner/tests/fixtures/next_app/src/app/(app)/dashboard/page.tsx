import { listInvoices } from "@/lib/invoices";
export default async function Page() { await listInvoices(); return null; }
