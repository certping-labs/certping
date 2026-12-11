// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";

import {
  ENDPOINT_PENDING_POLL_MS,
  useCheckPqcEndpoints,
  usePqcEndpoint,
  usePqcEndpoints,
} from "@/hooks/use-pqc-endpoints";
import { PERMISSIONS } from "@/lib/authz";
import { useAuthStore } from "@/stores/auth-store";
import {
  endpointList,
  hybridDetail,
  pendingEndpoint,
} from "@/test/fixtures/pqc-endpoints";

const mockList = jest.fn();
const mockGet = jest.fn();
const mockCheck = jest.fn();

jest.mock("@/lib/backend/pqc-endpoints", () => ({
  listPqcEndpoints: (...args: unknown[]) => mockList(...args),
  getPqcEndpoint: (...args: unknown[]) => mockGet(...args),
  checkPqcEndpoints: (...args: unknown[]) => mockCheck(...args),
}));

jest.mock("sonner", () => ({
  toast: { error: jest.fn(), success: jest.fn() },
}));

function wrapper({ children }: { children: React.ReactNode }) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return (
    <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
  );
}

function signInWith(permissions: string[]) {
  useAuthStore.setState({
    user: {
      authMethod: "LOCAL",
      email: "user@example.com",
      id: "user-1",
      organizationId: "org-1",
      organizationName: "Org",
      permissions,
      roles: [],
    },
  });
}

const settled = { ...endpointList, endpoints: [endpointList.endpoints[0]] };

describe("pqc endpoint hooks", () => {
  afterEach(() => {
    jest.useRealTimers();
  });

  it("polls the list while a host is pending, then stops", async () => {
    jest.useFakeTimers();
    mockList.mockResolvedValueOnce(endpointList).mockResolvedValue(settled);
    const { result } = renderHook(() => usePqcEndpoints(), { wrapper });

    await waitFor(() => expect(result.current.data).toEqual(endpointList));
    await act(async () => {
      await jest.advanceTimersByTimeAsync(ENDPOINT_PENDING_POLL_MS);
    });
    await waitFor(() => expect(result.current.data).toEqual(settled));
    await act(async () => {
      await jest.advanceTimersByTimeAsync(ENDPOINT_PENDING_POLL_MS * 3);
    });
    expect(mockList).toHaveBeenCalledTimes(2);
  });

  it("polls a pending detail and skips the request without a reference", async () => {
    jest.useFakeTimers();
    mockGet
      .mockResolvedValueOnce({ ...hybridDetail, ...pendingEndpoint })
      .mockResolvedValue(hybridDetail);
    const { result, rerender } = renderHook(
      ({ xref }: { xref: string | null }) => usePqcEndpoint(xref),
      { wrapper, initialProps: { xref: null as string | null } },
    );
    expect(mockGet).not.toHaveBeenCalled();

    rerender({ xref: "ept_pending" });
    await waitFor(() => expect(result.current.data?.pending).toBe(true));
    await act(async () => {
      await jest.advanceTimersByTimeAsync(ENDPOINT_PENDING_POLL_MS);
    });
    await waitFor(() => expect(result.current.data?.pending).toBe(false));
  });

  it("refuses to check without certificate:deploy", async () => {
    signInWith([PERMISSIONS.certificatesView]);
    const { result } = renderHook(() => useCheckPqcEndpoints(), { wrapper });

    act(() => result.current.mutate(undefined));

    await waitFor(() => expect(result.current.isError).toBe(true));
    expect(mockCheck).not.toHaveBeenCalled();
  });
});
