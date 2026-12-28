// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React from "react";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { TopActionsCard } from "./top-actions-card";

const SUMMARY = {
  totalCertificates: 100,
  pqcCompliant: 0,
  deprecated2030: 35,
  disallowed2035: 0,
  unknown: 65,
  highHndlRisk: 35,
  disallowedNow: 0,
  hybridComposite: 0,
  pqcDraft: 0,
};

describe("TopActionsCard", () => {
  it("shows each remediation count and its operational context", () => {
    render(<TopActionsCard summary={SUMMARY} onReviewStatus={jest.fn()} />);

    expect(screen.getByText("Top remediation actions")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: /review 2035 disallow queue/i }),
    ).toHaveTextContent("0");
    expect(
      screen.getByRole("button", { name: /plan 2030 migrations/i }),
    ).toHaveTextContent("35");
    expect(
      screen.getByRole("button", { name: /classify unknown algorithms/i }),
    ).toHaveTextContent("65");
    expect(
      screen.getByRole("button", { name: /review pqc-ready inventory/i }),
    ).toHaveTextContent("0");
    expect(
      screen.getByText("Key or signature algorithm not identified"),
    ).toBeInTheDocument();
  });

  it("leads with the disallowed-now queue when certificates are already below NIST minimums", async () => {
    const user = userEvent.setup();
    const onReviewStatus = jest.fn();
    render(
      <TopActionsCard
        summary={{ ...SUMMARY, disallowedNow: 4 }}
        onReviewStatus={onReviewStatus}
      />,
    );

    const tile = screen.getByRole("button", {
      name: /replace disallowed certificates/i,
    });
    expect(tile).toHaveTextContent("4");
    expect(screen.getAllByRole("button")[0]).toBe(tile);
    await user.click(tile);
    expect(onReviewStatus).toHaveBeenCalledWith("DISALLOWED_NOW");
  });

  it("gives the disallowed-now queue a full row, so the other four tiles fill the grid with no empty cell", () => {
    render(
      <TopActionsCard
        summary={{ ...SUMMARY, disallowedNow: 4 }}
        onReviewStatus={jest.fn()}
      />,
    );

    const tiles = screen.getAllByRole("button");
    expect(tiles).toHaveLength(5);
    expect(tiles[0]).toHaveClass("sm:col-span-2", "xl:col-span-4");
    for (const tile of tiles.slice(1)) {
      expect(tile).not.toHaveClass("sm:col-span-2");
      expect(tile).not.toHaveClass("xl:col-span-4");
    }
  });

  it("hides the disallowed-now queue when it is empty", () => {
    render(<TopActionsCard summary={SUMMARY} onReviewStatus={jest.fn()} />);

    expect(
      screen.queryByRole("button", {
        name: /replace disallowed certificates/i,
      }),
    ).not.toBeInTheDocument();
  });

  it("filters the inventory using the selected remediation status", async () => {
    const user = userEvent.setup();
    const onReviewStatus = jest.fn();
    render(
      <TopActionsCard summary={SUMMARY} onReviewStatus={onReviewStatus} />,
    );

    await user.click(
      screen.getByRole("button", { name: /plan 2030 migrations/i }),
    );

    expect(onReviewStatus).toHaveBeenCalledWith("DEPRECATED_2030");
  });

  it("lists the 2030 queue before the 2035 queue, and keeps both", () => {
    render(
      <TopActionsCard
        summary={{ ...SUMMARY, disallowed2035: 3 }}
        onReviewStatus={jest.fn()}
      />,
    );

    const labels = screen
      .getAllByRole("button")
      .map((button) => button.textContent ?? "");
    const plan2030 = labels.findIndex((label) => /plan 2030/i.test(label));
    const review2035 = labels.findIndex((label) => /review 2035/i.test(label));
    expect(plan2030).toBeGreaterThanOrEqual(0);
    expect(review2035).toBeGreaterThanOrEqual(0);
    expect(plan2030).toBeLessThan(review2035);
  });
});
