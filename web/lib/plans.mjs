// The one list of what each plan unlocks. The plan's slug in Clerk must be "pro".
// Finding, blocking and removing a virus is free on purpose: nobody should have to pay to get rid of one.
export const PLANS = {
  free: [],
  pro: ["deep-scan", "auto-protect", "pdf-report", "history"],
};
