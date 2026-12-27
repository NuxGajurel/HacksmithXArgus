"use client";
import { AuthenticateWithRedirectCallback } from "@clerk/nextjs";
// Google and GitHub send people back here. Anyone with something left to do goes on to our own form.
const up = "/sign-up#more", more = "/sign-in#more";
export function Back() {
  return <><p role="status">Signing you in.</p><div id="clerk-captcha" /><AuthenticateWithRedirectCallback signInUrl="/sign-in" signUpUrl="/sign-up" continueSignUpUrl={up} verifyEmailAddressUrl={up} firstFactorUrl="/sign-in" secondFactorUrl={more} resetPasswordUrl={more} signInFallbackRedirectUrl="/account" signUpFallbackRedirectUrl="/account" /></>;
}
