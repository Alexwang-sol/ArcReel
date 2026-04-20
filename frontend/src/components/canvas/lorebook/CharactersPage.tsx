import { useState } from "react";
import { useTranslation } from "react-i18next";
import { GalleryToolbar } from "./GalleryToolbar";
import { CharacterCard } from "./CharacterCard";
import { AssetFormModal } from "@/components/assets/AssetFormModal";
import { AssetPickerModal } from "@/components/assets/AssetPickerModal";
import { API } from "@/api";
import { useAppStore } from "@/stores/app-store";
import { errMsg } from "@/utils/async";
import type { Character } from "@/types";

interface Props {
  projectName: string;
  characters: Record<string, Character>;
  onSaveCharacter: (name: string, payload: { description: string; voiceStyle: string; referenceFile?: File | null }) => Promise<void>;
  onGenerateCharacter: (name: string) => void;
  onAddCharacter: (name: string, description: string, voiceStyle: string, referenceFile?: File | null) => Promise<void>;
  onDeleteCharacter?: (name: string) => Promise<void>;
  onRestoreCharacterVersion?: () => Promise<void> | void;
  onRefreshProject?: () => Promise<void> | void;
  generatingCharacterNames?: Set<string>;
  characterTaskErrors?: Map<string, string>;
  selectedCharacterName?: string;
}

export function CharactersPage({ projectName, characters, onSaveCharacter, onGenerateCharacter, onAddCharacter, onDeleteCharacter, onRestoreCharacterVersion, onRefreshProject, generatingCharacterNames, characterTaskErrors, selectedCharacterName }: Props) {
  const { t } = useTranslation(["dashboard", "assets"]);
  const [adding, setAdding] = useState(false);
  const [picking, setPicking] = useState(false);

  const entries = Object.entries(characters);

  // 使用传入的 selectedCharacterName，如果为空则默认选择第一个
  const effectiveSelection = selectedCharacterName && characters[selectedCharacterName]
    ? selectedCharacterName
    : (entries.length > 0 ? entries[0][0] : null);

  const handleImport = async (ids: string[]) => {
    try {
      await API.applyAssetsToProject({
        asset_ids: ids,
        target_project: projectName,
        conflict_policy: "skip",
      });
      useAppStore.getState().pushToast(t("assets:import_count", { count: ids.length }), "success");
      await onRefreshProject?.();
    } catch (err) {
      useAppStore.getState().pushToast(errMsg(err), "error");
    } finally {
      setPicking(false);
    }
  };

  return (
    <div className="flex flex-col h-full">
      <GalleryToolbar
        title={t("dashboard:characters")}
        count={entries.length}
        onAdd={() => setAdding(true)}
        onPickFromLibrary={() => setPicking(true)}
      />
      <div className="flex-1 overflow-hidden">
        {entries.length === 0 ? (
          <div className="p-4">
            <button
              type="button"
              onClick={() => setAdding(true)}
              className="w-full rounded-lg border border-dashed border-gray-700 py-16 text-center text-sm text-gray-500 transition-colors hover:border-indigo-500/60 hover:bg-gray-900/50 hover:text-gray-300 focus-ring"
            >
              {t("dashboard:no_characters_hint_clickable")}
            </button>
          </div>
        ) : (
          <div className="h-full p-4 overflow-y-auto flex justify-center">
            <div className="w-full max-w-4xl">
              {effectiveSelection && characters[effectiveSelection] && (
                <CharacterCard
                  name={effectiveSelection}
                  character={characters[effectiveSelection]}
                  projectName={projectName}
                  onSave={onSaveCharacter}
                  onGenerate={onGenerateCharacter}
                  onDelete={onDeleteCharacter}
                  onRestoreVersion={onRestoreCharacterVersion}
                  onReload={onRefreshProject}
                  generating={generatingCharacterNames?.has(effectiveSelection)}
                  errorMessage={characterTaskErrors?.get(effectiveSelection)}
                />
              )}
            </div>
          </div>
        )}
      </div>

      {adding && (
        <AssetFormModal
          type="character"
          mode="create"
          onClose={() => setAdding(false)}
          onSubmit={async ({ name, description, voice_style, image }) => {
            await onAddCharacter(name, description, voice_style, image ?? null);
            setAdding(false);
          }}
        />
      )}

      {picking && (
        <AssetPickerModal
          type="character"
          existingNames={new Set(Object.keys(characters))}
          onClose={() => setPicking(false)}
          onImport={(ids) => { void handleImport(ids); }}
        />
      )}
    </div>
  );
}
