// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import { PQC_STATUS_COPY, pqcStatusCopy } from "./pqc-status";

describe("pqcStatusCopy", () => {
  it("gives the copy of a known status", () => {
    expect(pqcStatusCopy("DISALLOWED_NOW")).toEqual({
      label: "Disallowed now",
      variant: "destructive",
    });
  });

  it("shows a status a newer server sends as Unknown instead of failing", () => {
    expect(pqcStatusCopy("SOME_FUTURE_STATUS")).toBe(PQC_STATUS_COPY.UNKNOWN);
  });
});
