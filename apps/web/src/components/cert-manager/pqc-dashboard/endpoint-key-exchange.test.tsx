// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React from "react";
import { render, screen } from "@testing-library/react";

import { completedCheck } from "@/test/fixtures/pqc-endpoints";
import { KeyExchangeValue } from "./endpoint-key-exchange";

describe("KeyExchangeValue", () => {
  it("names the hybrid the server accepted", () => {
    render(
      <KeyExchangeValue
        check={{ ...completedCheck, keyExchange: "SecP384r1MLKEM1024" }}
      />,
    );

    expect(screen.getByText("SecP384r1MLKEM1024")).toBeInTheDocument();
  });

  it("never names X25519MLKEM768 for a hybrid it was not told", () => {
    render(
      <KeyExchangeValue
        check={{
          ...completedCheck,
          keyExchange: null,
          postQuantumKeyExchange: true,
        }}
      />,
    );

    expect(screen.getByText("ML-KEM hybrid")).toBeInTheDocument();
    expect(screen.queryByText("X25519MLKEM768")).not.toBeInTheDocument();
  });
});
