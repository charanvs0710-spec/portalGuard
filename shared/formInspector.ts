import type {
  FieldCategory,
  FormFieldMetadata,
  FormFieldRisk,
  FormInspectionReport,
  InspectedFormField,
} from './schemas.js';

interface ClassificationRule {
  category: FieldCategory;
  riskLevel: FormFieldRisk;
  isSensitive: boolean;
  allowAutofill: boolean;
  reason: string;
  match: (sig: string, inputType: string, autocomplete: string) => boolean;
}

const CLASSIFICATION_RULES: readonly ClassificationRule[] = [
  {
    category: 'otp',
    riskLevel: 'sensitive',
    isSensitive: true,
    allowAutofill: false,
    reason: 'One-time passcodes grant immediate account access or authorize financial transfers. PortalGuard never reads, stores, or transmits OTP values.',
    match: (sig, _t, ac) =>
      ac === 'one-time-code' ||
      (!ac.startsWith('cc-') &&
        !/\b(cvv|cvc|cid|card)\b/.test(sig) &&
        /\b(otp|one[- ]?time|totp|2fa|mfa|verification[- ]?code|sms[- ]?code|auth[- ]?code|security[- ]?code)\b/.test(sig)),
  },
  {
    category: 'pin',
    riskLevel: 'sensitive',
    isSensitive: true,
    allowAutofill: false,
    reason: 'PINs protect banking cards, SIMs, and accounts. PortalGuard treats PIN fields as strictly inaccessible.',
    match: (sig) => /\b(pin|passcode|atm[- ]?pin|mpin|upi[- ]?pin)\b/.test(sig),
  },
  {
    category: 'password',
    riskLevel: 'sensitive',
    isSensitive: true,
    allowAutofill: false,
    reason: 'Passwords are primary authentication secrets. PortalGuard never reads, stores, or sends password values to AI or backend APIs.',
    match: (sig, inputType, ac) =>
      inputType === 'password' ||
      ac.includes('password') ||
      /\b(password|passwd|pwd|passphrase)\b/.test(sig),
  },
  {
    category: 'card_details',
    riskLevel: 'sensitive',
    isSensitive: true,
    allowAutofill: false,
    reason: 'Payment card numbers, expiry dates, and CVV/CVC codes can authorize unauthorized charges. Excluded from AI and storage.',
    match: (sig, _t, ac) =>
      ac.startsWith('cc-') ||
      /\b(card[- ]?number|credit[- ]?card|debit[- ]?card|cvv|cvc|cid|expir(y|ation)|card[- ]?holder)\b/.test(sig),
  },
  {
    category: 'banking_details',
    riskLevel: 'sensitive',
    isSensitive: true,
    allowAutofill: false,
    reason: 'Bank account, routing, or IBAN numbers can enable direct financial theft or ACH fraud. Strictly blocked from PortalGuard data pipelines.',
    match: (sig) =>
      /\b(iban|routing[- ]?number|account[- ]?number|bank[- ]?account|swift|sort[- ]?code|ifsc|netbanking|customer[- ]?id)\b/.test(sig),
  },
  {
    category: 'identity_info',
    riskLevel: 'sensitive',
    isSensitive: true,
    allowAutofill: false,
    reason: 'Government ID numbers (SSN, passport, national ID, license) carry severe identity-theft risk. Excluded from PortalGuard AI and logs.',
    match: (sig) =>
      /\b(ssn|social[- ]?security|passport|national[- ]?id|tax[- ]?id|driver'?s?[- ]?license|aadhaar|pan[- ]?number|dob|date[- ]?of[- ]?birth)\b/.test(sig),
  },
  {
    category: 'email',
    riskLevel: 'personal',
    isSensitive: false,
    allowAutofill: true,
    reason: 'Email addresses are personal contact data. May be autofilled only after explicit human approval on trusted portals.',
    match: (sig, inputType, ac) => inputType === 'email' || ac === 'email' || /\b(e-?mail|mail[- ]?address)\b/.test(sig),
  },
  {
    category: 'phone',
    riskLevel: 'personal',
    isSensitive: false,
    allowAutofill: true,
    reason: 'Phone numbers are personal contact data and may be targeted for SMS phishing. Requires explicit human approval before autofill.',
    match: (sig, inputType, ac) => inputType === 'tel' || ac === 'tel' || /\b(phone|mobile|telephone|cell)\b/.test(sig),
  },
  {
    category: 'address',
    riskLevel: 'personal',
    isSensitive: false,
    allowAutofill: true,
    reason: 'Postal addresses are personal identifying information. Requires explicit human approval before autofill.',
    match: (sig, _t, ac) =>
      ac.includes('address') ||
      ac === 'postal-code' ||
      /\b(street|address|city|zip|postal[- ]?code|billing[- ]?addr|shipping[- ]?addr)\b/.test(sig),
  },
  {
    category: 'name',
    riskLevel: 'personal',
    isSensitive: false,
    allowAutofill: true,
    reason: 'Full or partial names are personal data. Non-sensitive autofill is permitted only with explicit user confirmation.',
    match: (sig, _t, ac) =>
      ac === 'name' ||
      ac === 'given-name' ||
      ac === 'family-name' ||
      /\b(full[- ]?name|first[- ]?name|last[- ]?name|surname|your[- ]?name)\b/.test(sig),
  },
];

const CATEGORY_LABELS: Record<FieldCategory, string> = {
  name: 'Name',
  email: 'Email address',
  phone: 'Phone number',
  address: 'Mailing address',
  password: 'Password',
  otp: 'One-Time Passcode (OTP)',
  pin: 'PIN',
  banking_details: 'Banking details',
  card_details: 'Payment card details',
  identity_info: 'Government / Identity info',
  generic: 'General input',
};

export function classifyFormField(field: FormFieldMetadata): InspectedFormField {
  const inputType = (field.type || 'text').toLowerCase();
  const autocomplete = (field.autocomplete || '').toLowerCase();
  const signature = `${field.label} ${field.name} ${field.id} ${field.placeholder} ${autocomplete}`.toLowerCase();

  for (const rule of CLASSIFICATION_RULES) {
    if (rule.match(signature, inputType, autocomplete)) {
      return {
        id: field.id,
        name: field.name || field.id,
        label: field.label || field.placeholder || field.name || field.id,
        inputType,
        category: rule.category,
        riskLevel: rule.riskLevel,
        isSensitive: rule.isSensitive,
        allowAutofill: rule.allowAutofill,
        reason: rule.reason,
        required: Boolean(field.required),
      };
    }
  }

  return {
    id: field.id,
    name: field.name || field.id,
    label: field.label || field.placeholder || field.name || field.id,
    inputType,
    category: 'generic',
    riskLevel: 'low',
    isSensitive: false,
    allowAutofill: false,
    reason: 'Standard non-sensitive field descriptor. PortalGuard still avoids reading or storing its contents.',
    required: Boolean(field.required),
  };
}

/**
 * Inspects visible form metadata WITHOUT reading, storing, or returning field values.
 */
export function inspectFormFields(fields: FormFieldMetadata[]): FormInspectionReport {
  const inspected = fields.map(classifyFormField);
  const sensitiveCount = inspected.filter((f) => f.isSensitive).length;
  const personalCount = inspected.filter((f) => f.riskLevel === 'personal').length;
  const hasCredentialRequest = inspected.some((f) => f.category === 'password');
  const hasOtpOrPinRequest = inspected.filter((f) => f.category === 'otp' || f.category === 'pin').length;
  const hasFinancialRequest = inspected.some(
    (f) => f.category === 'banking_details' || f.category === 'card_details',
  );
  const hasIdentityRequest = inspected.some((f) => f.category === 'identity_info');

  const uniqueCategories = Array.from(new Set(inspected.map((f) => CATEGORY_LABELS[f.category])));

  return {
    totalFields: inspected.length,
    sensitiveCount,
    personalCount,
    hasCredentialRequest,
    hasOtpOrPinRequest,
    hasFinancialRequest,
    hasIdentityRequest,
    fields: inspected,
    requestedInfoSummary: uniqueCategories,
    inspectedAt: new Date().toISOString(),
  };
}
