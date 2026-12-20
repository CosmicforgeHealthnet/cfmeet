import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { userService } from "@/services/user.service";
import { accountService } from "@/services/account.service";
import type { UpdateProfileRequest } from "@/types/user";
import { AxiosError } from "axios";
import { ApiErrorResponse } from "@/types/auth";
import { useSyncExternalStore } from "react";

import { storageStore } from "@/store";
import { accountSession, SessionEndedError } from "@/lib/auth/session";

export function useProfile() {
  const sessionVersion = useSyncExternalStore(
    accountSession.subscribe,
    accountSession.version,
    serverSessionVersion,
  );

  return useQuery({
    queryKey: ["user-profile", sessionVersion],
    queryFn: async ({ signal }) => {
      // The hint only starts recovery. A valid account profile comes from the API.
      if (!(await accountSession.getAccessToken())) return null;
      try {
        const user = await userService.getProfile(signal);
        if (sessionVersion === accountSession.version()) {
          storageStore.setUser({ id: user.id, username: user.username, role: user.role, status: user.status });
        }
        return user;
      } catch (error) {
        if (error instanceof SessionEndedError || (error as AxiosError | undefined)?.response?.status === 401) return null;
        throw error;
      }
    },
    enabled: sessionVersion >= 0,
    staleTime: 60_000,
    retry: false,
  });
}

const serverSessionVersion = () => -1;

export function useUpdateProfile() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: (data: UpdateProfileRequest) => userService.updateProfile(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["user-profile"] });
    },
    onError: (error: AxiosError<ApiErrorResponse>) => {
      console.error(
        "Profile update error:",
        error.response?.data?.error?.message,
      );
    },
  });
}

