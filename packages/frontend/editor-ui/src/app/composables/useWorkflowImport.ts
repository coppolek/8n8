import { computed, type ShallowRef } from 'vue';
import { useRoute } from 'vue-router';
import { useCanvasOperations } from '@/app/composables/useCanvasOperations';
import { VIEWS } from '@/app/constants';
import type { INodeUi, IWorkflowDb } from '@/Interface';
import type { WorkflowDataUpdate } from '@n8n/rest-api-client/api/workflows';
import { getNodesWithNormalizedPosition } from '@/app/utils/nodeViewUtils';
import { injectWorkflowDocumentStore } from '@/app/stores/workflowDocument.store';
import { useNDVStore } from '@/features/ndv/shared/ndv.store';
import { canvasEventBus } from '@/features/workflows/canvas/canvas.eventBus';

export function useWorkflowImport(
	currentNDVStore: ShallowRef<ReturnType<typeof useNDVStore> | null>,
) {
	const route = useRoute();
	const { resetWorkspace, initializeWorkspace, fitView } = useCanvasOperations();

	const isDemoRoute = computed(() => route.name === VIEWS.DEMO);
	const workflowDocumentStore = injectWorkflowDocumentStore();

	async function importWorkflowExact({
		workflow: workflowData,
	}: {
		workflow: WorkflowDataUpdate;
	}) {
		if (!workflowData.nodes || !workflowData.connections) {
			throw new Error('Invalid workflow object');
		}

		resetWorkspace();

		await initializeWorkspace({
			...workflowData,
			nodes: getNodesWithNormalizedPosition<INodeUi>(workflowData.nodes),
		} as IWorkflowDb);

		currentNDVStore.value = useNDVStore(workflowDocumentStore.value.documentId);

		if (isDemoRoute.value) {
			// VueFlow drops edges when node handles haven't been created yet
			// ("Edge source or target is missing"). Clear connections so VueFlow only
			// processes nodes first, then re-apply via onNodesInitialized when handles exist.
			//workflowDocumentStore.value.setConnections({});
			canvasEventBus.emit('setConnections:onNodesInit', workflowData.connections);
			canvasEventBus.emit('fitView:onNodesInit');
		} else {
			fitView();
		}
	}

	return { importWorkflowExact };
}
