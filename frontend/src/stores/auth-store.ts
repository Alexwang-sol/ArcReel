import { create } from "zustand";
import { getToken, setToken as saveToken, clearToken } from "@/utils/auth";

interface AuthState {
  token: string | null;
  username: string | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  isOAAuth: boolean; // 标识是否通过 OA 认证
  initialize: () => Promise<void>;
  login: (token: string, username: string) => void;
  logout: () => void;
  setLoading: (loading: boolean) => void;
}

export const useAuthStore = create<AuthState>((set) => ({
  token: null,
  username: null,
  isAuthenticated: false,
  isLoading: true,
  isOAAuth: false,

  initialize: async () => {
    // 1. 先检查 localStorage 的 token
    const token = getToken();
    if (token) {
      set({ token, isAuthenticated: true, isLoading: false, isOAAuth: false });
      return;
    }

    // 2. 如果没有 token，尝试检测 OA 认证（发送请求到后端，让网关添加 OA 请求头）
    try {
      const resp = await fetch("/api/v1/auth/verify", {
        method: "GET",
        credentials: "include", // 携带 Cookie，让网关从 Cookie 中提取 OA 信息
        headers: {
          // 不携带 Authorization，让后端检测 OA 请求头
          "Accept-Language": "zh",
        },
      });

      if (resp.ok) {
        // OA 认证成功
        const data = (await resp.json()) as { valid: boolean; username: string };
        set({
          token: null, // OA 不需要 token
          username: data.username,
          isAuthenticated: true,
          isLoading: false,
          isOAAuth: true,
        });
        return;
      }
    } catch (err) {
      // 网络错误或后端异常，继续正常登录流程
      console.debug("OA 认证检测失败，使用传统登录:", err);
    }

    // 3. 没有任何认证，需要用户登录
    set({ isLoading: false });
  },

  login: (token, username) => {
    saveToken(token);
    set({ token, username, isAuthenticated: true, isLoading: false, isOAAuth: false });
  },

  logout: () => {
    clearToken();
    set({ token: null, username: null, isAuthenticated: false, isOAAuth: false });
  },

  setLoading: (isLoading) => set({ isLoading }),
}));
